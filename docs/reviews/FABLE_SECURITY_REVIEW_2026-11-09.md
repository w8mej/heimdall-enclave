# Fable Security Review — depot (2026-11-09)

- **Commit reviewed:** `7365a30ea0183db42ee030087b77e8fbae4aee04` (clean working tree).
- **Reviewer:** Claude (Fable 5.2), static review. **No finding below was reproduced by execution.** No proof-of-concept code was written, at the owner's direction. Every finding carries a `path:line` argument and a validation procedure for macOS.
- **Confidence vocabulary:** nothing is `Confirmed`. `Likely` = the code path is unambiguous from reading. `Possible` = depends on Apple platform behaviour that must be checked on bare metal.
- **This review is partial.** Section 10 lists what was and was not read. Absence of a finding in an unread component means nothing.

---

## 1. Executive summary

The five issues to know about first:

1. **Any local process can probably latch the host into hardware-integrity quarantine, and there is no way out** (F-01, F-02, F-03). The root supervisor forwards fault reports for any admitted peer without checking who asked, and it also listens on a system-wide Mach service that authenticates nobody. In L3 one report latches. The code that clears a latch is only ever called from tests.
2. **The L3 pre-egress redaction gate does not inspect egress** (F-06, F-07). Custody asks the auditor to approve an empty chunk and then checks the reply against hashes taken from the reply. The streaming proxy that would pass real bytes through the gate is not linked into any daemon. The detector itself misses patterns that straddle a chunk boundary or follow a digit.
3. **A human approving an A3/A4 action cannot see what they are approving** (F-08, F-10). The sheet shows action class, tool name, row count and SAS words. Arguments and target are a hash. The tool name is unvalidated text in a clipped box, and the occlusion detector exempts any window whose owner name contains "coreauth".
4. **The shipped hydration worker is a stub that admits anything** (F-13). It runs as UID 702 from a release binary, decides "tampered" by filename substring, fills R2/swarm models with `0x42` bytes, and joins an unvalidated job field into a filesystem path. Four daemons can write its job file.
5. **`install.sh` runs as root on a directory the unprivileged user owns** (F-12). The integrity check reads its checksums from that same directory, then root executes a script from it and installs its pin file as the mesh trust anchor.

**Release readiness.** I would not ship any profile from this commit.

- **L1:** blocked by F-12 and F-13. F-01/F-02/F-03 make a two-report denial of service available.
- **L2:** as L1, plus F-08/F-09/F-10 on the approval path that L2 relies on for A3/A4.
- **L3:** furthest from ready. Its distinguishing controls are the ones found hollow: the egress gate (F-06), one-strike quarantine with no recovery (F-03), k-of-n grants (F-04, F-18), NVRAM-anchored state (F-14) and the Team-ID requirement (F-15).

---

## 2. Findings table

Status is from a keyword reconciliation against `docs/reviews/*` and `docs/IMPLEMENTATION_LEDGER.md` (section 5). `CLAIMED-DONE` means a prior document describes the control as implemented and the code disagrees.

| ID | Title | Severity | CVSS v4.0 | Confidence | Layer | Status | Location |
|:---|:---|:---|:---|:---|:---|:---|:---|
| F-01 | Root supervisor serves every request to every admitted peer | High | AV:L/AC:L/AT:P/PR:L/UI:N/VC:N/VI:L/VA:H/SC:N/SI:L/SA:H | Likely | Implementation | NEW | `crates/enclave-core/src/supervisor.rs:356` |
| F-02 | Mach exception service is unauthenticated and trusts message contents | High | AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:L/VA:H/SC:N/SI:L/SA:H | Possible | Implementation | NEW | `supervisor.rs:682-760`, `launchd/com.enterprise.enclave.supervisor.plist:24` |
| F-03 | Quarantine latch has no reachable recovery path | High | AV:L/AC:L/AT:P/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:H | Likely | Design / Doc-drift | CLAIMED-DONE | `crates/enclave-zk-auditor/src/quarantine.rs:242,256` |
| F-04 | Per-host unquarantine grant is replayable; TTL field is unsigned | Medium | AV:L/AC:L/AT:P/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N | Likely | Design | NEW | `quarantine.rs:288`, `crates/enclave-crypto/src/multisig.rs:85` |
| F-05 | 300 s respawn throttle is recorded but never enforced | Medium | AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N | Likely | Implementation | CLAIMED-DONE | `supervisor.rs:384,557,732` |
| F-06 | L3 custody egress gate approves an empty chunk and self-verifies | High | AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N | Likely | Implementation | CLAIMED-DONE | `crates/enclave-custody-vaultd/src/egress_uds.rs:66,94` |
| F-07 | Redaction automaton gaps; DFA AIR does not constrain transitions | Medium | AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N | Likely | Implementation / Proof | NEW | `crates/enclave-zk-auditor/src/zk/lasso_dfa.rs:85,90`, `zk/redact.rs:170` |
| F-08 | Approval sheet omits arguments and target; tool name unvalidated | High | AV:L/AC:L/AT:P/PR:L/UI:A/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N | Likely | Design | NEW | `crates/enclave-custody-vaultd/src/intent.rs:104,203` |
| F-09 | Intent helper peer check fails open and admits any console-user process | Medium | AV:L/AC:L/AT:N/PR:L/UI:P/VC:N/VI:L/VA:H/SC:N/SI:N/SA:N | Likely | Implementation | NEW | `helpers/enclaveintent/Sources/enclaveintent/main.swift:119,147,182` |
| F-10 | Occlusion detector: name-substring exemption and fail-open branch | High | AV:L/AC:L/AT:N/PR:L/UI:A/VC:N/VI:H/VA:N/SC:N/SI:H/SA:N | Likely | Implementation | NEW | `.../OcclusionDetector.swift:45,63` |
| F-11 | Biometric evaluation is not bound to the SEP signing operation | Medium | AV:L/AC:H/AT:P/PR:L/UI:A/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N | Possible | Design | KNOWN-OPEN (variant of ledger D2) | `.../IntentSheet.swift:147,254` |
| F-12 | Root installer trusts a user-writable build directory | High | AV:L/AC:L/AT:P/PR:L/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H | Likely | Config/Deploy | NEW | `packaging/macos/install.sh:44,51`, `Makefile:5` |
| F-13 | Hydration worker in release build is an unverified stub | High | AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:L/SC:N/SI:H/SA:N | Likely | Implementation | NEW | `crates/mcp-enclave/src/deploy/hydrate.rs:295,493,530` |
| F-14 | Quarantine and sealed state are file-backed; delete-to-reset | Medium | AV:L/AC:L/AT:P/PR:H/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N | Likely | Doc-drift | CLAIMED-DONE | `crates/enclave-core/src/nvram.rs:105`, `quarantine.rs:55` |
| F-15 | L3 Team-ID gate is satisfied by a run-time environment variable | Medium | AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N | Likely | Config/Deploy | NEW | `crates/mcp-enclave/src/deploy/install.rs:51` |
| F-16 | Installer swallows packet-filter failures | Medium | AV:L/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:L/SI:N/SA:N | Likely | Config/Deploy | NEW | `packaging/macos/install.sh:159-174` |
| F-17 | Custody k-of-n verifier is test-only, skips UV, burns counters | Low | AV:L/AC:H/AT:P/PR:L/UI:N/VC:N/VI:L/VA:L/SC:N/SI:N/SA:N | Likely | Design | NEW | `crates/enclave-custody-vaultd/src/quorum.rs:65` |
| F-18 | Lean modules prove properties of toy models; bridged FSM is unused | Medium (assurance) | n/a | Likely | Proof / Doc-drift | KNOWN-OPEN in part | `proofs/lean4/Enclave/*`, `crates/enclave-agent-runtime/src/flow_fsm.rs` |
| F-19 | Seatbelt and provisioning looseness (several small items) | Low | AV:L/AC:H/AT:P/PR:L/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N | Likely | Config/Deploy | NEW | `launchd/*.sb`, `launchd/provision-accounts.sh:112,129` |
| F-20 | HEAD does not build off macOS; two CI jobs cannot run | Info | n/a | Likely | Test-gap | NEW | `crates/enclave-core/src/power.rs:430,441` |
| F-21 | Unpinned third-party action in the security-lint workflow | Low | AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N | Likely | Supply chain | NEW | `.github/workflows/security-lint.yml:31` |

---

## 3. Finding details

Validation steps are written for a disposable macOS VM or a spare Apple-silicon Mac with the enclave installed. None of them should be run on the bring-up machine. Where a step needs root or a rule-2-forbidden command, that is stated.

### F-01 — Root supervisor serves every request to every admitted peer

**Invariant:** INV-04 (peers cannot latch the host), INV-05 (wipe is supervisor/operator only).

**Description.** `supervisor::serve` admits three kinds of peer: UID 702 (`enclave-swarm-syncd`), root running the signed CLI, and the console user running the signed intent helper (`supervisor.rs:341-352`). The request handler binds the peer as `_peer` and never reads it (`supervisor.rs:356`). All five request types are therefore available to all three peers.

```rust
// crates/enclave-core/src/supervisor.rs:356
let handler = move |_peer: &crate::ipc::PeerCredentials,
                    req: SupervisorRequest| -> EnclaveResult<SupervisorResponse> {
    Ok(match req {
        ...
        SupervisorRequest::WipeFanout(trigger) => { fanout_wipe(&sock_dir_cl, dev, trigger) ... }
        SupervisorRequest::ReportFault(f) => {
            let res = report_fault_to_zk(&sock_dir_cl, dev, f)?;
```

`report_fault_to_zk` connects to the auditor as root. The auditor's own guard only asks whether the caller is root:

```rust
// crates/enclave-zk-auditor/src/service.rs:757-762
// GAP-12: daemons never self-report and peers cannot latch the fleet.
if peer.uid != 0 && peer.uid != enclave_core::ipc::geteuid() {
    fail!(EPERM, "FAULT_REPORTER_REJECTED", ...
```

So the guard is satisfied by the supervisor acting on behalf of UID 702.

**Scenario.** An attacker who controls the UID 702 process (the daemon with outbound TCP/UDP 443 and inbound UDP 4433 per `cas.sb`, which parses TUF metadata, Bao streams and peer traffic) sends the supervisor a `ReportFault` with a non-null address. The auditor records a strike; in L3 the first strike latches (`quarantine.rs:232`). The same peer can send `WipeFanout` or `SessionLocked` repeatedly, which zeroizes key material in every daemon each time.

**Impact.** Host-wide denial of service from the most exposed daemon, made persistent by F-03. The quarantine signal also loses its meaning as evidence of a hardware or memory-integrity event.

**Minimal fix.** Branch on `peer.uid` and `peer.code_identity` per request: `EnforceRevocation` for 702 only; `SessionLocked` for the intent helper only; `ReportFault` and `WipeFanout` for root-as-CLI only (or remove `ReportFault` from the socket entirely and keep it internal to the exception listener).

**How to validate / test the fix.** Add a unit test beside `supervisor.rs` tests that drives the handler with a `PeerCredentials { uid: 702 }` and asserts `ReportFault` and `WipeFanout` return `EPERM`. On a VM: from a process running as `_enclavecas` with the installed binary's identity this cannot be exercised without compromising the daemon, so the unit test at the handler boundary is the practical check. Reverting the fix must make that test fail.

**What would change the rating.** Down to Medium if recovery (F-03) is wired and L3 needs more than one strike. Up to Critical if the same handler gains any request that returns key material.

---

### F-02 — Mach exception service is unauthenticated and trusts message contents

**Invariant:** INV-04.

**Description.** The supervisor LaunchDaemon registers `com.enterprise.enclave.exception` under `MachServices` (`launchd/com.enterprise.enclave.supervisor.plist:24-28`), which places it in the system bootstrap domain. The listener thread (`supervisor.rs:682-765`) receives a message, classifies it and forwards a fault report as root. It does not check:

- the sender (no audit trailer is requested or read; `trailer: [u8; 32]` at the end of `MachExceptionRequest` is unused),
- `msgh_id`, `msgh_size`, or `body.msgh_descriptor_count`,
- that the `task` port in the message belongs to an enclave daemon.

After replying it releases two port names read from the message body:

```rust
// crates/enclave-core/src/supervisor.rs:760-761
let _ = mach_port_deallocate(mach_task_self_, req.thread.name);
let _ = mach_port_deallocate(mach_task_self_, req.task.name);
```

When a message arrives without port descriptors, the kernel does not translate those fields; they are whatever integers the sender put there, interpreted as names in the root supervisor's own port namespace.

**Scenario.** (1) Any process that can look up the service name sends a message shaped like an exception request. The supervisor reports a fault as root, with the same consequences as F-01 but without first compromising a daemon. Every daemon's Seatbelt profile explicitly allows this lookup (`(allow mach-lookup (global-name "com.enterprise.enclave.exception"))` in all of `adapter.sb`, `cas.sb`, `custody.sb`, `ifc.sb`, `zk.sb`). (2) The unvalidated deallocation lets a sender drop send rights the root process holds, by name. At minimum that destabilises the supervisor (it is `KeepAlive`, so it restarts); whether it can be turned into port-name reuse inside a root process I did not analyse.

**Why `Possible`.** I could not run this. The two platform facts to confirm are that a non-root GUI-session process can `bootstrap_look_up` a system-domain `MachServices` name by default, and that the kernel delivers a non-complex message of this size to the listener's `mach_msg` receive.

**Impact.** Unprivileged, local, persistent denial of service in L3 (one message), two messages in L1/L2. Possible memory-safety-class issue in a root process.

**Minimal fix.** Request the audit trailer (`MACH_RCV_TRAILER_AUDIT`) and reject senders that are not the kernel. Require `msgh_id` to be the expected exception-raise id, `MACH_MSGH_BITS_COMPLEX` set and `msgh_descriptor_count == 2` before touching `thread.name` / `task.name`. Resolve the `task` port to a PID/audit token and require it to be one of the five daemon UIDs. Prefer generating the receive routine with MIG (`mach_exc_server`) over a hand-rolled struct.

**How to validate.** In a VM as a normal user: check whether `launchctl print system/com.enterprise.enclave.supervisor` lists the endpoint and whether a trivial client obtains a send right with `bootstrap_look_up`. Then watch `/var/log/enclave/supervisor.log` and `mcp-enclave status` for `quarantine_latched=true` after a single well-formed-size message. After the fix, the same message must be dropped and the auditor's strike count must not change.

**What would change the rating.** Down to Low if lookup of the service is in fact restricted to the daemon UIDs on current macOS. Up to Critical if the deallocation is shown to give control of a port name in the root process.

---

### F-03 — Quarantine latch has no reachable recovery path

**Invariant:** INV-06 (recovery only by k-of-n grant or TUF fleet grant).

**Description.** `Quarantine::unquarantine_quorum` (`quarantine.rs:242`) and `unquarantine_fleet` (`quarantine.rs:256`) exist. A search of all non-test Rust shows no caller: `ZkRequest` has no unquarantine variant (`enclave-zk-auditor/src/service.rs:690-800` handles `Status`, `VerifyFrame`, `VerifySeries`, `ReportFault`, `DeferWitness`, `Wipe`, `GateEgress`, `ProveEpoch`, `Heartbeat`), and `crates/mcp-enclave/src` contains the word only in a health message (`deploy/health.rs:126`). `RespawnTracker` aside, a latched auditor returns `HARDWARE_INTEGRITY_QUARANTINE` from every `ensure_clear()` call site (`service.rs:500,616,725,736,773,786`) indefinitely.

`docs/reviews/PRODUCTION_READINESS_REVIEW.md:197` states "Recovery requires an authorized `UnquarantineGrant` target distributed via TUF or an operator multi-sig quorum ceremony."

**Impact.** Combined with F-01 or F-02 this is a brick: fail-closed with no supported way to fail back. The only practical recovery is F-14 (delete the state directory as root), which is exactly the "raw override" the design says does not exist.

**Minimal fix.** Add an `Unquarantine { grant }` request restricted to root-as-CLI, a `mcp-enclave quarantine clear` subcommand, and a runbook entry. Fix F-04 first so the grant is not replayable.

**How to validate.** In a VM, latch deliberately (root can call `ReportFault` through the CLI identity in a test build), then attempt recovery using only documented commands. Today there is none; after the fix, recovery must succeed with a valid grant and fail with a grant for another host or cdhash.

---

### F-04 — Per-host unquarantine grant is replayable; TTL field is unsigned

**Invariant:** INV-06.

**Evidence.**

```rust
// crates/enclave-zk-auditor/src/quarantine.rs:288
format!("depot-UnquarantineGrant-v1\0{host_id}\0{cdhash}").into_bytes()
```

The signed bytes contain no nonce, incident id, generation or time. `QuorumSignature.collected_at_ms` is a field beside the signature, not under it (`multisig.rs:17-26`), and the TTL check at `multisig.rs:85` compares that unsigned field to `now_ms`.

**Scenario.** Once custodians sign one grant for host H running build C, anyone who has seen that grant can present it again after any later latch on the same host and build, with `collected_at_ms` set to the current time. The strike limit then stops bounding repeated integrity faults.

**Impact.** Unreachable today because of F-03. It becomes High the moment recovery is wired.

**Minimal fix.** Include in the digest: the sealed-store generation at latch time (or a fresh challenge emitted by the latched auditor), and an explicit expiry. Drop `collected_at_ms` or move it under the signature.

**How to validate.** Unit test: latch, clear with a grant, latch again, present the identical grant with a new `collected_at_ms`; must fail after the fix (it passes today — see the existing test at `quarantine.rs:405` for the harness shape).

---

### F-05 — 300 s respawn throttle is recorded but never enforced

**Evidence.** `RespawnTracker::is_throttled` (`supervisor.rs:557`) is referenced only by `crates/enclave-core/tests/mach_classification.rs`. The two `record_delay` call sites use the wrong key: `f.fault_addr as u32` at `supervisor.rs:384` and the constant `0` at `supervisor.rs:732`; the map is documented as keyed by daemon UID. launchd restarts the daemons on its own `ThrottleInterval`.

`docs/IMPLEMENTATION_LEDGER.md:478-479` describes the tracker as the implemented control.

**Impact.** After a strike that does not latch (L1/L2 first strike), the crashed daemon returns in seconds, not 300 s. An attacker retrying a probabilistic memory-corruption attempt gets many more tries per day than the design intends.

**Fix / validation.** Identify the faulting daemon from the task port (needed for F-02 anyway), key by its UID, and have the supervisor hold the job down (`launchctl disable`/`bootout` then timed `bootstrap`) for the delay. Test on a VM by killing a daemon with a fault signal and timing its return.

---

### F-06 — L3 custody egress gate approves an empty chunk and self-verifies

**Invariant:** INV-09 (in L3 no unredacted C4 byte crosses an external sink without `pi_redact`).

**Evidence.**

```rust
// crates/enclave-custody-vaultd/src/egress_uds.rs:64-67
let req = ZkRequest::GateEgress {
    d_jcs: ByteBuf::from(d_jcs.to_vec()),
    chunk: ByteBuf::new(),
};
...
// :94
proof.verify(self.zk_pubkey.as_ref(), &d_jcs_hash, &chunk_hash)?;
```

Three separate problems:

1. The chunk is always empty, so the auditor runs its detector over zero bytes and approves. The call checks that the auditor is alive and not latched; it checks nothing about data.
2. `d_jcs_hash` and `chunk_hash` passed to `verify` are destructured from the response (`egress_uds.rs:77-82`), not recomputed from the request. The comparison inside `RedactProofV1::verify` (`redact.rs:94` onward) is therefore the response against itself.
3. `zk_pubkey` is `None` on the production constructor (`UdsEgressGate::new`, used at `entry.rs:224`). With `expected_signer == None`, `verify` accepts whatever key is embedded in the proof. No pinning is possible in any case, because the auditor generates the key at each start (`enclave-zk-auditor/src/service.rs:295`, `SigningKey::generate`) and nothing distributes it.

Separately, `ToolEgressProxy` (`crates/enclave-tool-host/src/proxy.rs`), which does send real bytes, is referenced only inside its own crate and tests. The agent runtime imports `enclave_tool_host::host::ToolHost`, not the proxy. I found no production path on which tool output bytes reach `GateEgress`.

The ledger records GAP-25 as "PASS (verified on bare metal)" and says `verify` checks "against UID 705's pinned key" (`docs/IMPLEMENTATION_LEDGER.md:789,1108`).

**Impact.** In L3 the control described as a synchronous pre-egress content gate is, on the custody path, a liveness ping. Authentication of the reply rests entirely on the Unix-socket UID check.

**Minimal fix.** Decide what custody's gate is for. If it gates a release of detokenized data, pass that data. Recompute both hashes locally. Give the auditor a persistent, sealed signing key, publish its public half through the same channel as the VK digest, and make `expected_signer` non-optional. Wire `ToolEgressProxy` into the actual tool-output path or delete it.

**How to validate.** Unit test: a fake auditor that returns a proof signed with a throwaway key over arbitrary hashes must be rejected by `UdsEgressGate::approve` (today it is accepted; `crates/enclave-custody-vaultd/tests/egress_gate.rs` has the harness). Integration: in an L3 VM, send a tool result containing a test SSN through a real agent turn and confirm from the auditor's journal that a non-empty `GateEgress` was evaluated.

---

### F-07 — Redaction automaton gaps; DFA AIR does not constrain transitions

**Evidence.**

- Each call starts from state 0: `eval_dfa_bytes(0, chunk)` (`redact.rs:170`). The final state is returned in the proof but never fed into the next chunk. A pattern split across two chunks is not seen. The proxy splits at fixed 64 KiB offsets, so this happens without any adversary for long outputs.
- The automaton (`lasso_dfa.rs:90-115`) has no failure transitions. On a mismatch it falls to `(_, digit) => 1` or `_ => 0` without re-examining the bytes already consumed. A nine-digit pattern immediately preceded by another digit is consumed out of phase and not flagged. Tracing `d` + `ddd-dd-dddd`: states 1,2,3, then the fourth digit takes `(3, digit) => 5`, the following `-` resets to 0, and the remainder never reaches the reject state.
- Only ASCII digits with optional ASCII hyphens are recognised. Any other separator, digit script or encoding passes. This is inherent in a single-pattern detector and should be stated as its scope.
- `LassoDfaAir::eval` (`lasso_dfa.rs:45-87`) constrains booleans and `next.state == cur.next_state`, and then discards the current state: `let _ = state;` (`:85`). Nothing ties `next_state` to `(state, byte)`, or `is_digit`/`is_hyphen` to `byte`. A prover can supply any state sequence that avoids reject. `docs/reviews/ZK_UNDERCONSTRAINT_AUDIT_2026-11-06.md` does not mention this chip.
- `pi_redact` is an Ed25519 signature by the auditor over hashes and a final state (`redact.rs:28-70`). It is an attestation, not a proof; the module header and FS-705 references call it an in-circuit proof.

**Fix.** Carry the DFA state across chunks within one stream (bind a stream id and chunk index into the signed bytes). Build the automaton with proper failure links (Aho-Corasick or a regex DFA compiled from the pattern). Either constrain the transition with a lookup argument over `(state, byte_class, next_state)` and range-check the byte, or stop describing the chip as soundness-bearing. Document the detector's scope honestly.

**How to validate.** Table-driven unit tests against `eval_dfa_bytes` and `evaluate_and_prove_chunk`: the same test pattern (use the documented invalid range, e.g. area `000`) whole, split at every offset, and with one leading digit. All must reject after the fix. For the AIR, add a negative test that builds a trace with a wrong `next_state` and expects proof generation or verification to fail.

---

### F-08 — Approval sheet omits arguments and target; tool name unvalidated

**Invariant:** INV-07 (what you see is what you sign).

**Evidence.**

```rust
// crates/enclave-custody-vaultd/src/intent.rs:203-212
pub fn localized_reason(&self) -> EnclaveResult<String> {
    let d = self.d_jcs()?;
    Ok(format!("[{:?}] {} ({} rows) | SAS: {}",
        self.action_class, self.tool_name,
        self.row_count_bound.unwrap_or(1),
        enclave_crypto::sas::sas_words(&d)))
}
```

This string is the only content the helper renders (`IntentSheet.swift:57`, `reasonBox.string = prompt.localizedReason`) and the only text given to `LAContext` (`:147`).

1. **Not shown:** `target_namespace`, the arguments (present only as `canonical_arguments_blake3`), `spiffe_id` (which agent is asking), `data_class`, `custody_grant`, `qif_millibits_delta`. Two intents for the same tool with different recipients or record ids produce sheets that differ only in the SAS words, and the human has no second trusted display to compare those words against.
2. **`tool_name` is checked for length only** (`intent.rs:104`, `self.tool_name.len() > 128`). `synthesize_summary` rejects control characters, but `validate()` does not call it and `human_summary_trusted` is an optional caller-supplied field that `validate()` only length-checks. A tool name may contain newlines, bidirectional controls or text imitating the rest of the line.
3. **The text box clips.** `reasonBox` is a fixed 432×110 pt `NSTextView`, 13 pt monospace, not scrollable (`IntentSheet.swift:52-58`): roughly six lines. Content pushed past that is not visible. The real row count and SAS words come after the tool name.

**Scenario.** The requester of an approval is UID 704 acting on model output, and tool names originate from tool registration. A requester that controls the tool-name string can make the visible part of the sheet state a benign name, a row count and plausible SAS words, with the true suffix out of view. Even without that, a correct sheet for "send" or "export" does not tell the approver where the data is going.

**Impact.** The human factor in A3/A4 (Touch ID and YubiKey touch) authorises a digest the human cannot relate to an action. This is the control L2 and L3 rely on to stop a subverted agent.

**Minimal fix.** In `validate()`: restrict `tool_name` to `[A-Za-z0-9_.:-]`, require it to be in the signed tool registry, and reject any intent whose `human_summary_trusted` is present (custody should synthesise it, as the module header says). Render structured fields in separate labelled rows in the sheet — action class, tool, target namespace, row bound, data class, and a custody-derived digest of the arguments rendered by a per-tool trusted formatter — instead of one free-form string. Truncate with a visible marker, never clip.

**How to validate.** Unit test on `IntentPayloadV1::validate` with a tool name containing `\n`, U+202E and `|`; must fail after the fix. Manual test on a Mac: run `enclave-intent` in its test mode with a long multi-line reason and photograph what is and is not visible.

---

### F-09 — Intent helper peer check fails open and admits any console-user process

**Evidence.**

```swift
// helpers/enclaveintent/Sources/enclaveintent/main.swift:147-156
if getsockopt(clientFd, 0, LOCAL_PEERCRED, &peerCred, &credLen) == 0 {
    let peerUid = peerCred.cr_uid
    let myUid = geteuid()
    if peerUid != 703 && peerUid != myUid { ... close; return }
}
```

- If `getsockopt` fails, execution continues with no check.
- `peerUid == myUid` is accepted. In production `myUid` is the console user, so every process in the user's session may submit prompts. The Rust side verifies the helper's code identity (`biometric.rs:353`); the helper does not verify custody's.
- A new connection overwrites `self.activeSheet` (`main.swift:182`) while an earlier sheet is pending. The earlier sheet's completion is never called, so custody's ceremony times out.
- The socket is created with `unlink`/`bind`/`chmod 0660` (`main.swift:119`) in `/var/run/enclave/intent`, provisioned `_piivault:staff 2770` (`launchd/provision-accounts.sh:112`). Every member of `staff` — every ordinary local account — can delete or replace entries in that directory.
- When `bioKeyBlob` is empty the helper creates a new SEP key and returns its public key and blob (`IntentSheet.swift:158-167`). Any console-user process can trigger that path.

**Impact.** A process running as the logged-in user cannot forge custody's SEP signature (it lacks the key blob and the per-ceremony nonce). It can: put up genuine-looking "Enclave Security Authorization" sheets with arbitrary text and real Touch ID prompts (training users to approve, or harvesting a touch for a key it had the helper create); cancel any real approval by connecting at the right moment; and remove the socket.

**Fix.** Fail closed when credentials are unavailable. Use `LOCAL_PEERTOKEN` and check custody's code requirement, as the Rust side does. Drop the `myUid` branch from release builds. Serialise sheets (refuse a second connection while one is active). Make the socket directory `root:wheel 0755` with a per-user subdirectory owned by the console user, or move to a per-user launchd socket.

**How to validate.** On a Mac, as the logged-in user, connect to the socket with a framed CBOR prompt and observe that a sheet appears today; after the fix the connection must be closed before any UI. Start a real ceremony and connect a second client mid-prompt; the first must complete normally after the fix.

---

### F-10 — Occlusion detector: name-substring exemption and fail-open branch

**Invariant:** INV-08 (approval only after 500 ms unoccluded).

**Evidence.**

```swift
// helpers/enclaveintent/Sources/enclaveintent/OcclusionDetector.swift:45-47
guard onScreenList.contains(where: { ($0[kCGWindowNumber as String] as? Int) == sheetWindowNumber }) else {
    return false
}
// :61-66
if let ownerName = win[kCGWindowOwnerName as String] as? String {
    let lower = ownerName.lowercased()
    if lower.contains("coreauth") || lower == "window server" || lower == "windowserver" { continue }
}
```

- `kCGWindowOwnerName` is the owning application's name, which the application's author chooses. Any app whose name contains "coreauth" is skipped by the check and may cover the sheet completely.
- If the sheet is not in the on-screen list (other Space, off-screen, not yet mapped) the function answers "not occluded". Likewise if the window-list call returns nil (`:48-50`).
- Windows with alpha below 0.05 are ignored (`:71`); such a window can still receive clicks intended for Cancel or Report.

**Impact.** Display spoofing from the user's session — named in the review brief as in scope — defeats the dwell gate without tripping `UI_OCCLUSION_ABORT`.

**Fix.** Exempt by PID of known system processes resolved through their code signature (Apple anchor), not by name. Treat "sheet not on screen" and API failure as occluded. Do not exempt transparent windows that accept mouse events.

**How to validate.** Build a trivial AppKit app, name it so it matches the substring, raise a borderless window above the sheet at a higher window level, and run the helper's `--test-occlusion`-style flow: today the outcome will not be `occluded`. After the fix it must be.

---

### F-11 — Biometric evaluation is not bound to the SEP signing operation

**Evidence.** `armTouchID` evaluates a fresh `LAContext` with the intent text (`IntentSheet.swift:147`), then calls `signWithSepKey` (`:254`), which builds a `SecKey` from the blob and signs with no `kSecUseAuthenticationContext`. The key's ACL is `.biometryCurrentSet` (`:210`), so the Secure Enclave will require its own authorisation for the signature. That second authorisation is presented by the system without the intent text.

`docs/IMPLEMENTATION_LEDGER.md:360-366` records that a context cannot be transferred from the GUI session to UID 703 and adopts design D2 (sign in the helper). It does not address binding within the helper process, where both calls happen.

**Impact (to confirm on hardware).** Either two Touch ID prompts per approval, the binding one carrying no description — which habituates users to an unexplained prompt — or, if the first evaluation's result is reused by the system, no issue. Also note the fallbacks at `:169-175` and `:183-189`, which return `.approved` with a constant `0xaa…` signature when signing fails; custody rejects it, but the helper should report failure.

**Fix / validation.** Attach the evaluated `LAContext` to the key (`SecKeyCreateWithData` attributes or `kSecUseAuthenticationContext` in the same process) and set `localizedReason` on that context. On a Mac with Touch ID, count prompts per approval and record the text on each.


---

### F-12 — Root installer trusts a user-writable build directory

**Invariant:** INV-02 (peer code identity rests on a root-owned pin file), INV-01 (UID 501 is untrusted).

**Evidence.** `packaging/macos/build.sh` refuses to run as root and writes `.enclave-local/dist/` as the invoking user. `packaging/macos/install.sh`, run with `sudo`, then:

```sh
# install.sh:44
( cd "$DIST" && shasum -a 256 -c SHA256SUMS >/dev/null ) || { ... exit 1; }
# install.sh:45-47   codesign --verify --strict on each binary (ad-hoc signatures verify for any binary)
# install.sh:51
sh "$DIST/launchd/provision-accounts.sh"
```

and later installs `$DIST/bin/*` as `root:wheel 0755`, installs `$DIST/codesign-pins.json` as the root-owned pin file, and may execute `./target/release/mcp-enclave` or `$DIST/bin/mcp-enclave` as root for `pf install` (`install.sh:159-163`). `SHA256SUMS` is inside `$DIST`. `Makefile:5` resolves `CLI` to `./target/release/mcp-enclave` or `./.enclave-local/dist/bin/mcp-enclave` and runs it under `$(SUDO)`.

**Scenario.** Anything running as the developer's account between `build.sh` and `sudo install.sh` — or at any earlier time, since the tree is theirs — can change a file in `dist`, regenerate `SHA256SUMS`, and have root execute or install it. The pin file that defines "the genuine daemons" for local-pins mode comes from the same place.

**Self-critique.** In the bring-up flow the person at UID 501 is also the administrator typing `sudo`, so this is not a cross-person escalation. It matters because the product's premise is that code at UID 501 (agents, tools, malware) is hostile, and this is the step that establishes the trust root. It does not apply to a notarised `.pkg` delivered by MDM, which I did not review in depth.

**Fix.** Build into a root-owned staging directory, or have `build.sh` print the SHA-256 of `SHA256SUMS` and require the operator to pass it to `install.sh` out of band. Copy `dist` to a fresh root-owned `mktemp -d` directory and verify there before executing anything from it. Never run binaries from the working tree under `sudo`.

**How to validate.** In a VM: run `build.sh`, append a harmless `touch /var/root/marker` line to `dist/launchd/provision-accounts.sh`, regenerate `SHA256SUMS` with `shasum`, run `sudo sh packaging/macos/install.sh`, and check for the marker. After the fix the install must stop at verification.

---

### F-13 — Hydration worker in release build is an unverified stub

**Invariant:** INV-10 (model weights are admitted only after TUF + Bao verification), INV-03 (no simulation in release).

**Evidence.** `launchd/com.enterprise.enclave.hydrate.plist` runs `/opt/enterprise/enclave/bin/mcp-enclave deploy hydrate-worker` as `_enclavecas`, triggered by `WatchPaths`. The worker reads `/var/run/enclave/jobs/hydration.json` (`hydrate.rs:201`). That directory is `_enclavecas:_enclave_cas_c 2775` (`launchd/provision-accounts.sh:129`); group members are `_llmagent`, `_piivault`, `_enclaveifc`, `_enclavezk` (`provision-accounts.sh:70-73`). None of this is behind the `simulation` feature.

```rust
// crates/mcp-enclave/src/deploy/hydrate.rs:294-295
let is_tampered = std::env::var("depot_TEST_TAMPER_DMG").as_deref() == Ok("1")
    || dmg_path_str.contains("tampered");
// :371-376  (DMG path) root computed from whatever file was found, then stored as verified
let root_hex = enclave_swarm_syncd::bao::bao_root(&found_data);
let dest = chunk_dir.join(&root_hex);
let _ = std::fs::write(&dest, &found_data);
// :493  (R2 / swarm path)
let slice_data = vec![0x42u8; slice_size as usize];
// :530
let model_target_file = models_dir.join(&job.target);
```

1. **No verification.** The DMG branch attaches the image named in the job, reads the first regular file, and calls it verified unless the path contains the word "tampered" or the content starts with `TAMPERED_PAYLOAD`. The computed root is compared with nothing. The comment above the quarantine-attribute removal says "only after cryptographic verification".
2. **No download.** The R2 and swarm branch writes four 16 KiB slices of `0x42` and stores the concatenation as the model. A host hydrated this way holds a 64 KiB dummy file reported as `completed` with a `bao_root`.
3. **Path traversal.** `job.target` is never validated and is joined into `chunks/{target}-slice-{i}` and `models/{target}`. A target containing `../` writes outside the store with UID 702's rights. `job.dmg_path` is any path UID 702 can read, handed to `hdiutil attach`.
4. **Test hooks in release.** `depot_TEST_TAMPER_DMG`, `depot_INJECT_HYDRATE_FAIL`, and behaviour keyed on the substrings "tampered" and "fail" in job fields.

`scripts/check-release-no-simulation.sh` cannot see this: it searches for four marker strings that only the custody simulation embeds.

**Scenario.** A compromised model runner (UID 701, the process that parses weights and runs inference on untrusted prompts) writes a job. UID 702 then mounts an image of the attacker's choosing — disk-image parsing is a large kernel-adjacent attack surface — and writes attacker-chosen bytes under attacker-chosen names in the CAS tree it owns.

**Impact.** The supply-chain guarantee for weights is absent on this path, and a low-privilege daemon gains a file-write primitive as the network-facing one.

**Fix.** Make the jobs directory writable only by root/the CLI. Validate `target` against the slugs in the signed `enclave.lock.toml` and against `[a-z0-9._-]+`. Replace the stub with the real `enclave-swarm-syncd` admission path (TUF target lookup, Bao-verified streaming), or remove the LaunchDaemon until that exists. Move every `depot_*` test hook behind `cfg(test)` or the `simulation` feature. Extend the release check to fail on any `std::env::var("depot_` in non-test code.

**How to validate.** Run the existing `crates/mcp-enclave/tests/hydrate.rs` harness (it accepts `jobs_dir`/`cas_dir` overrides) with: a DMG containing arbitrary bytes and a neutral filename (must be rejected after the fix, is accepted today); `source: "r2"` (inspect the resulting model file — today it is 65 536 bytes of `B`); a `target` with a parent-directory component (must be rejected).

---

### F-14 — Quarantine and sealed state are file-backed; delete-to-reset

**Evidence.** `nvram::load_hiq` uses the firmware variable only when the caller is root:

```rust
// crates/enclave-core/src/nvram.rs:104-105
let is_root = crate::ipc::geteuid() == 0;
let use_file = dev || !cfg!(target_os = "macos") || !is_root || cfg!(test);
```

The caller is the auditor, UID 705, so in production the "NVRAM record" is `enclave-hiq.nvram.json` in the daemon's own directory. Its MAC key derives from `sealing.key` in that directory (`sealed.rs`, `sealing_key`). `Quarantine::open` treats the directory as never initialised when `sealing.key` is absent (`quarantine.rs:55`) and starts clean. Removing the directory's contents therefore clears a latch.

`sealed.rs` says this plainly in its header ("the guarantees hold against peers and partial file restoration, not against root replacing the whole directory"). `docs/IMPLEMENTATION_LEDGER.md:482` says the state is persisted "in `IODeviceTree:/options` variable `enclave-hiq`" on bare metal, and the Phase-3B row reads "SEP-MACed NVRAM latch". The same file-backed store holds the QIF ledger, YubiKey sign-count high-water marks and TUF trust state.

**Impact.** Root, or the owning daemon, can roll back or erase any of these. For quarantine this contradicts "no raw override exists". For sign counts and TUF it removes clone detection and rollback protection against an attacker with that daemon's file access.

**Fix / validation.** Either route the checkpoint through the root supervisor (which can write NVRAM) or through a SEP-held key and counter, or correct the ledger. Validate in a VM: latch, stop the auditor, empty `/var/db/enclave/zk`, start it, read `quarantine_latched` from status.

---

### F-15 — L3 Team-ID gate is satisfied by a run-time environment variable

**Evidence.**

```rust
// crates/mcp-enclave/src/deploy/install.rs:51-52
let has_team_id = std::env::var("depot_SIGNING_TEAM_ID").is_ok()
    || option_env!("depot_SIGNING_TEAM_ID").is_some();
```

The signing mode that the daemons actually use is fixed at compile time (`codesign.rs:35`, `TEAM_ID` from `option_env!`). Exporting the variable with any value when running `deploy install --profile L3` passes the gate on a build that was compiled for local pins. The same expression is at `deploy/hydrate.rs:85`.

**Impact.** L3 can be deployed with ad-hoc signatures and local pins while the installer reports the Team-ID requirement met. An operator following a stale runbook does this by accident.

**Fix / validation.** Use `enclave_core::codesign::signing_mode()` only. Unit test: with the env var set and a local-pins build, `check_l3_signing_mode("L3")` must return `L3_REQUIRES_TEAM_ID`.

---

### F-16 — Installer swallows packet-filter failures

**Evidence.** `install.sh:159-174`: each of `mcp-enclave pf install …`, `pfctl -a … -f …`, `pfctl -f /etc/pf.conf` and `pfctl -E` ends in `2>/dev/null || true`.

**Impact.** If anchor generation, rule load or enabling pf fails, installation still reports success and the model runner's network isolation rests on Seatbelt alone. I did not check whether `deploy verify` tests the loaded ruleset; if it does, this is Low.

**Fix / validation.** Fail the install on any pf step. In a VM, make `/etc/pf.conf` unparsable before installing and confirm the installer exits non-zero; confirm `pfctl -a com.enterprise.llm.isolation -sr` shows the rules after a good install.

---

### F-17 — Custody k-of-n verifier is test-only, skips UV, burns counters

**Evidence.** `verify_quorum` (`crates/enclave-custody-vaultd/src/quorum.rs:44`) is called only from `tests/chained_ceremony.rs`. Within it:

- `verify_assertion(cred, &resp, grant_digest, false, counters)` (`:65`) — user verification is not required for an org-root (A4) approval.
- `collected_at` is unauthenticated, as in F-04.
- Each valid approval advances the persisted sign counter even when the quorum as a whole fails. Re-submitting the same approval later then fails `SIGN_COUNT_REGRESSION`. One approval submitted alone is spent.
- Distinctness is by credential id. Two credentials on one custodian's key count as two custodians unless enrolment prevents it (not reviewed).

**Impact.** Low while unwired. These become real the day it is used.

---

### F-18 — Lean modules prove properties of toy models; bridged FSM is unused

See section 6. Summary: no `sorry`, `axiom` or `native_decide` was found. The issue is what the statements say. The sampled modules define a small record or boolean function and prove an identity about that definition. `RustModelBridge.lean` transcribes `flow_fsm.rs` by hand, and `FlowGate` has no caller outside its own file (`crates/enclave-agent-runtime/src/lib.rs:22` is the only reference). `docs/FORMAL_METHODS_DEFENSE.md:43` acknowledges the transcription gap; it does not say the transcribed code is dead.

---

### F-19 — Seatbelt and provisioning looseness

- Every daemon profile allows `network-outbound` to any Unix socket under `/private/var/run/enclave`, so the sandbox does not express the adjacency matrix; only socket group modes and `PeerPolicy` do.
- `browser.sb:13` allows `process-exec` from `/Applications/Google Chrome.app` and `/Applications/Chromium.app`. `/Applications` is writable by the `admin` group. Whoever can place a bundle at the Chromium path chooses what `_cdpbrowser` executes. The profile also grants read/write to all of `/private/tmp` and has no network or Mach allowances, so I doubt Chrome starts under it at all (see section 9).
- Hard-coded UID 501: the pf rule at `crates/mcp-enclave/src/pf.rs:74-75`, and `unwrap_or(501)` when `/dev/console` cannot be read (`biometric.rs:337`). Custody's profile grants no access to `/dev/console`, so the fallback may be the normal path.
- `runtime.rs:252`: the in-process sandbox applies only if `--sandbox-profile` is passed. The plists use the `/usr/bin/sandbox-exec -f` wrapper instead, so this is not a gap today, but a daemon started without either runs unsandboxed and does not notice.

---

### F-20 — HEAD does not build off macOS

`crates/enclave-core/src/power.rs:441` names `Errno::ENOSYS`, which `error.rs:13-34` does not define; the stub module at `power.rs:430` lacks the doc comment the crate lint requires. Both are inside `#[cfg(not(target_os = "macos"))]`. The `ubuntu-24.04` leg of the Rust matrix and the "Multi-UID mesh and cross-UID revocation (root, Linux)" job in `.github/workflows/ci.yml` cannot compile at this commit. Per the owner's direction this is recorded as information only: it does not affect the Mac product, but it does mean the one CI job that exercises real UID separation is currently not running.

### F-21 — Unpinned third-party action

`.github/workflows/security-lint.yml:31` uses `dtolnay/rust-toolchain@stable`; the other actions are pinned to commit hashes. Line 49 runs `brew install shellcheck cargo-deny || true`, so a missing linter does not fail the job.

---

## 4. Invariant matrix

**Limitation:** I did not read the FS-701…FS-708 specifications, the ADRs, the threat model or the runbooks, so I did not extract invariants from them as Phase A step 2 requires. The invariants below are the ones stated in code comments, the review brief and the ledger passages I opened. A full matrix is outstanding.

| ID | Invariant (source) | Enforcement | Test | Status |
|:---|:---|:---|:---|:---|
| INV-01 | Each daemon runs under its own UID and refuses any other (`runtime.rs:198`) | `check_identity` | `tests/multiuid.rs` (Linux only; F-20) | Enforced; test currently not running |
| INV-02 | A peer is admitted on UID **and** code identity (`ipc.rs:346`, `codesign.rs`) | `PeerPolicy::check_with`, `darwin::verify_peer` | Unit test with injected verifier (`ipc.rs` tests) | Enforced on macOS; module header says the Security.framework binding "has not yet been executed on Apple silicon" |
| INV-03 | No simulated hardware in release (`check-release-no-simulation.sh`) | Cargo features; marker grep | The script | Partial: custody simulation is gated; hydration stub and env hooks are not (F-13) |
| INV-04 | Peers cannot latch quarantine (`service.rs:760`) | UID check in auditor | none found | Contradicted (F-01, F-02) |
| INV-05 | Wipe only by supervisor/operator (`service.rs:779`) | UID check in auditor | none found | Contradicted via supervisor (F-01) |
| INV-06 | Quarantine clears only by k-of-n or TUF grant (`quarantine.rs:12`) | Library functions | `quarantine.rs` unit tests | Documented but absent from the daemon (F-03); replayable (F-04); bypassable by deletion (F-14) |
| INV-07 | Human approves exactly the intent shown (`intent.rs` header) | `d_JCS` binding; `localized_reason` | `tests/hw_intent.rs` not read | Partial: digest is bound, display is not (F-08) |
| INV-08 | 500 ms unoccluded dwell before arming (`biometric.rs:27`) | `OcclusionDetector`, `verify_approval` | Scripted provider | Partial (F-10); timestamps are helper-reported |
| INV-09 | L3 egress passes the redaction gate (`redact.rs` header) | `UdsEgressGate`, `ToolEgressProxy` | `tests/egress_gate.rs`, `tests/egress_proxy.rs` | Enforced only in tests' own wiring (F-06, F-07) |
| INV-10 | Weights admitted only after TUF + Bao verification | `enclave-swarm-syncd` admission (not read) | not read | Contradicted on the hydrate-worker path (F-13); main path not assessed |
| INV-11 | Sealed state detects rollback (`sealed.rs`) | MAC + generation checkpoint | `sealed.rs` tests | Enforced against partial restore only (F-14) |
| INV-12 | Respawn delayed 300 s after a strike (`quarantine_types.rs:44`) | `RespawnTracker` | `tests/mach_classification.rs` | Enforced only in the test (F-05) |
| INV-13 | TUF role thresholds count distinct keys whose id is the key hash (`tuf.rs:364-398`) | `verify_threshold` | `tests/tuf_interop.rs` not run | Enforced on reading; untested by me |
| INV-14 | L3 requires Team-ID signing (`install.rs:47`) | `check_l3_signing_mode` | not found | Partial (F-15) |
| INV-15 | FRI: 84 queries, blow-up 4, 16-bit PoW (`engine.rs:59-63`) | Constants in `engine.rs`; schema `const` | not run | Constants match the brief; soundness claim not assessed (section 9) |

---

## 5. Prior-work reconciliation

**Method and limit.** After Phase A, I searched the six files in `docs/reviews/`, `docs/IMPLEMENTATION_LEDGER.md` and `docs/FORMAL_METHODS_DEFENSE.md` for the identifiers in my findings and read the surrounding lines. I did **not** read those documents through, did not enumerate their Critical/High items, and did not revert any fix to see whether its test fails. The sampling the brief asks for in Phase B step 1 is outstanding.

| Prior claim | Where | What the code shows | Result |
|:---|:---|:---|:---|
| Recovery from quarantine by `UnquarantineGrant` (TUF or quorum); "no raw boolean override exists" | `PRODUCTION_READINESS_REVIEW.md:197`; `REMEDIATION_LEDGER_2026-11-04.md:65` | Functions exist, no caller; deleting state clears the latch | Claimed, not present (F-03, F-14) |
| `RespawnTracker` records a 300 s delay on a strike | `IMPLEMENTATION_LEDGER.md:478-479` | Recorded under wrong keys, never consulted | Present but ineffective (F-05) |
| `enclave-hiq` persisted in NVRAM on bare metal | `IMPLEMENTATION_LEDGER.md:482`; Phase-3B row `:283` ("met in software") | File for any non-root caller; the caller is UID 705 | Claimed, not present for the daemon that uses it (F-14) |
| GAP-25 egress gate PASS on bare metal; `verify` checks "UID 705's pinned key"; custody "verifies signature and digests" | `IMPLEMENTATION_LEDGER.md:789,1108,1116` | Empty chunk; hashes from the response; signer `None`; key regenerated per start | Claimed, not present (F-06) |
| Biometric context cannot cross to UID 703; design D2 adopted | `IMPLEMENTATION_LEDGER.md:360-366` | Consistent with the helper signing locally | Present; leaves F-11 open |
| Intent socket directory `_piivault:staff 2770` | `IMPLEMENTATION_LEDGER.md:385` | As stated | Present; I consider the mode itself a weakness (F-09) |
| `RustModelBridge` is a manual transcription with an acknowledged gap | `FORMAL_METHODS_DEFENSE.md:43` | As stated; additionally the Rust FSM is unused | Known-open; dead-code aspect is new (F-18) |
| WYSIWYS regression F-013 (L2 A3 single-tap) | `ADVERSARIAL_SPEC_REVIEW_2026-11-04.md:723` | Different issue from F-08; I did not check its fix | Not sampled |

No hits in any prior document for: the supervisor ignoring its peer, `mach_port_deallocate`, the grant digest or `collected_at`, the empty chunk, chunk boundaries, `LOCAL_PEERCRED`, the hydration worker's behaviour, `SHA256SUMS` trust, or `ENOSYS`. The ZK under-constraint audit does not mention `LassoDfaAir`.

---

## 6. Proof audit

**Coverage:** 43 modules, 4 885 lines, 159 theorems. I read seven in part and did not build any (`lake` unavailable). A search of all modules found no `sorry`, `admit`, `axiom`, `opaque` or `native_decide`. `scripts/check-lean.py` was not read.

| Module | Claimed (title / doc-comment) | Actually stated |
|:---|:---|:---|
| `FriProximitySoundness` | FRI proximity soundness | A record with a `max_poly_degree : Nat`; `fold` halves it. Theorems: the folded field equals the old one divided by two; it is smaller when ≥ 2. Nothing about proximity, queries or soundness error. |
| `HybridKdfCombiner` | Hybrid KDF dual security; "a quantum attacker … cannot compromise the master key" | `is_secure := !(a_broken && b_broken)`; theorem: that is true iff one of them is false. A De Morgan identity over a definition that assumes the conclusion. |
| `HpkeAuthEncapSoundness` | Auth-encap ciphertext integrity | `authDecap` returns `some` iff three `Nat` fields equal three arguments; theorems restate the `if`. |
| `StarkAirSoundness` | AIR soundness, quotient divisibility | Rows of four `Nat`s; the transition predicate is `seq+1` and `prev = curr`. Theorems unfold that predicate. Not the Rust AIRs in `zk/*.rs`. |
| `ZkWitnessUniqueness` | Witness uniqueness | Same style over a three-field row; not read in full. |
| `PeerTokenPidReuseImmunity` | PID-reuse spoofing impossible | A model where respawn increments a counter; theorem about that counter. The kernel is the definition. |
| `RustModelBridge` | Translation validation / bisimulation with `flow_fsm.rs` | `rustStep` matches `FlowGate::on` arm for arm on my comparison. The link is by eye. `FlowGate` is not used by the runtime. |
| Other 36 modules | — | **Not read.** Titles suggest the same pattern; that is a suspicion, not a finding. |

Nothing connects any proof to the binary: no extraction, no shared source of truth, no test that fails when Rust and Lean diverge.

---

## 7. Test-adequacy results

**No mutations were run.** The workspace did not finish compiling in my environment (F-20, then build time), and macOS-only paths cannot be exercised there at all. What I can say from reading:

- `check-release-no-simulation.sh` has a positive control for its four markers but would pass with F-13 present, and does not inspect the `dist` actually shipped (for example a `depot_YUBIKEY=emulated` build).
- `tests/egress_gate.rs` and `tests/egress_proxy.rs` construct their own gate clients; they do not show that a daemon routes data through the gate.
- `tests/mach_classification.rs` tests `RespawnTracker` in isolation, which is why F-05 is invisible to it.
- The supervisor tests run in dev mode with one UID, so per-peer authorisation (F-01) cannot be observed by them.

Suggested first mutations for you to run on the Mac: delete the body of the `ReportFault` UID check in `service.rs:760`; change `eval_dfa_bytes(0, …)` to a constant accept; make `OcclusionDetector.isOccluded` return `false`. Record which suites stay green.

---

## 8. Surprise register

| # | Assumption | How to verify | Blast radius if false |
|:--|:---|:---|:---|
| S-1 | `SecCodeCopyGuestWithAttributes` + `SecCodeCheckValidity` behave as coded for ad-hoc `identifier … and cdhash H"…"` requirements (`codesign.rs` header: "not yet executed on Apple silicon") | On hardware: start the mesh, connect a same-UID process that is not the pinned binary, expect `PEER_CODE_*` rejection | All peer authentication reduces to UID |
| S-2 | A system-domain `MachServices` name is reachable from user sessions and sandboxed daemons | `launchctl print system/…`; lookup from a GUI app | Decides F-02's severity |
| S-3 | `/var/run/enclave/*` survives reboot. Directories are created only by `provision-accounts.sh` at install; daemons never create them in production mode (`ipc.rs:531`) | Reboot the VM, `ls -ld /var/run/enclave/*`, check daemon logs for `IPC_DIR_MISSING` | Enclave does not start after any reboot |
| S-4 | `sandbox-exec` (deprecated) continues to exist and the profiles permit the daemons to start | Fresh install on current macOS; `log stream --predicate 'sender == "Sandbox"'` | Daemons fail to start, or run unsandboxed if someone "fixes" it by removing the wrapper |
| S-5 | pf `group`/`user` rules match sockets of the daemon accounts, and the anchors are referenced from the active `pf.conf` after OS updates | `pfctl -sr -a com.enterprise.llm.isolation`; attempt outbound from a `_llmagent` shell | Model runner egress isolation is Seatbelt-only |
| S-6 | A SEP key blob with `.biometryCurrentSet` cannot be used without a fresh biometric match, by any process holding the blob | On hardware, call the signing API with the blob from another process | F-09 becomes signature forgery |
| S-7 | YubiKey firmware in use increments `signCount` on every assertion | Read two consecutive assertions | Every second approval fails, or clone detection is void |
| S-8 | UIDs 701–707 and GIDs 87xx are free on managed Macs | `dscl . -list /Users UniqueID` across the fleet | Provisioning collides with a real account |
| S-9 | `hdiutil attach` of an operator-supplied image as a daemon account is safe | Covered by F-13; remove the path | Kernel/disk-image parser exposure |
| S-10 | Custodians never sign two grants for the same host and build | Process review | F-04 |

---

## 9. Suspicions

Not substantiated. Each needs the stated check.

1. **FRI soundness wording.** 84 queries at ρ = 1/4 with 16 bits of grinding gives about 100 bits only under the Johnson-bound analysis and counting grinding as security; the unique-decoding bound gives roughly 57 + 16. "≥ 100-bit proven" may overstate. Needs a cryptographer to check against the Plonky3 0.8 parameters and the extension-field size.
2. **Browser sandbox cannot launch Chrome.** `browser.sb` has no network, Mach or IOKit allowances. Either the CDP feature is non-functional or it is run some other way in practice. Check on a Mac.
3. **Sign-count and TUF state rollback by a single daemon** follow from F-14 but I did not trace the stores' call sites.
4. **`simulation` feature unification.** Three crates enable `simulation` on themselves through `[dev-dependencies]`. With resolver 2, `cargo build --workspace --bins` should not unify it, and `build.sh` uses that form. `ci.yml:112` builds `--all-targets` into the same `target/` before the release check; I could not run the build to confirm the release binaries are rebuilt cleanly. Check by running `strings` for the four markers on `target/release/*` after `cargo test --release`.
5. **Enrolment trust-on-first-use.** The helper returns `enrolledPubkey`/`enrolledBlob` when sent an empty blob. I did not read how custody decides when to send an empty blob or whether a state reset re-opens enrolment.
6. **`sandbox_init` with `SANDBOX_NAMED` and a file path** (`runtime.rs:331-348`) may not load a file profile at all. Unused today.
7. **Console UID from `/dev/console` under sandbox** (F-19) may always fall back to 501.
8. **The remaining 36 Lean modules** and the `Test/*.lean` files likely follow the pattern in section 6.

---

## 10. Coverage statement

**Read fully or nearly so**

`crates/enclave-core/src/{runtime.rs, codesign.rs (to the end of verify_peer setup), sealed.rs, quarantine_types.rs}`; `crates/enclave-crypto/src/{multisig.rs, replay.rs}`; `crates/enclave-custody-vaultd/src/{quorum.rs, egress_uds.rs, intent.rs, ctap/assertion.rs}`; `crates/enclave-zk-auditor/src/{quarantine.rs, zk/redact.rs, zk/lasso_dfa.rs}`; `crates/enclave-agent-runtime/src/flow_fsm.rs` (transition function); `helpers/enclaveintent/Sources/enclaveintent/{main.swift, IntentSheet.swift, OcclusionDetector.swift}`; `launchd/{custody,adapter,browser}.sb`, `launchd/enclave-daemon.entitlements`, `packaging/EnclaveCustody.app/custody.teamid.entitlements.in`; `packaging/macos/build.sh`; `scripts/check-release-no-simulation.sh`; `Makefile`; `Cargo.toml`; all crate `Cargo.toml` feature sections.

**Read partially**

`enclave-core/src/{ipc.rs (policy, bind, directory checks), supervisor.rs (serve, classification, exception listener), nvram.rs, daemon.rs, power.rs (stub only)}`; `enclave-custody-vaultd/src/biometric.rs`; `enclave-zk-auditor/src/{service.rs (request handler), zk/engine.rs (parameters only)}`; `enclave-crypto/src/tuf.rs (threshold and target verification)`; `enclave-tool-host/src/proxy.rs`; `mcp-enclave/src/deploy/{hydrate.rs, install.rs (signing-mode check)}`, `mcp-enclave/src/pf.rs (rule strings)`; `packaging/macos/install.sh`; `launchd/provision-accounts.sh`; launchd plists (arguments and accounts); `launchd/{ifc,cas,zk}.sb` (rule census); `.github/workflows/*.yml` (step list); seven Lean modules (section 6); `docs/IMPLEMENTATION_LEDGER.md`, `docs/FORMAL_METHODS_DEFENSE.md` and `docs/reviews/*` (keyword excerpts only, after Phase A).

**Not read**

- `enclave-core`: audit, clock, egress, fsutil, guarded, host_config, ifc_envelope, intent_draft, jcs, label, pii, poseidon2, profile, qif, resource, rng, secret, seq, slab, user_turn.
- `enclave-crypto`: dpop, hpke_envelope, ohttp, pqc, pop_biscuit, sas, canonical_json, epoch, time, b64.
- `enclave-custody-vaultd`: sep, darwin_sep, ceremony, service, vault, lease, oidc, factors, ingress, lifecycle, zeroizer, entry, all of `ctap/` except `assertion.rs`, the emulator.
- `enclave-agent-runtime`: everything except the FSM (pdp, cedar_engine, delegation, a2a, plan, turn, heap, context_dag, registry, service, tools, policies).
- `enclave-swarm-syncd`: everything (admission, bao, cas, cas_uri, fastcdc, fuse, sanitizer, seedgate, revocation, snapshot, transport).
- `enclave-model-runnerd`: everything (safetensors, manifest, arena and `arena_metal.m`, paged_attention, screencapture, dfa, ece, classes, backends, C++ shims).
- `enclave-zk-auditor`: air, imt_air, merkle_air, poseidon2_air, sig_air, lookup, manifest, field, relation, rollup, cohort, tombstone, witness, thermal, entry; `tools/zk-audit/audit_chips.py`.
- `enclave-tool-host` host and ticket; `enclave-client-gateway`; `mcp-enclave` main, ctl, launchd, devtuf, deploy health/preflight/purge/verify, both extra binaries; `services/ledger-gateway`.
- `helpers/enclaveintent/.../CBOR.swift`.
- `packaging/pkg/**`, `packaging/macos/{uninstall,verify-*}.sh`, `packaging/fido-mds/yubico.json`, `core/*.sh`, all of `adapters/**`, `scripts/` other than the release check.
- `schemas/**` (one example file opened), `deny.toml`, `Cargo.lock`, `.cargo/*`.
- `examples/executive-poc/**`.
- `README.md`, every `docs/FEATURE_*.md`, ADRs, threat model, runbooks, roadmap.
- 36 of 43 Lean modules; all `Test/*.lean`; `scripts/check-lean.py`.
- All Rust test files, except as noted by name.

Paths in `git ls-files` outside the brief's table: `.cargo/`, `.github/CODEOWNERS`, `.github/dependabot.yml`, `.semgrep.yml`, `CONTRIBUTING.md`, `SECURITY.md`, `pyproject.toml`, `tests/__init__.py`, `docs/{ARCHITECTURE_SPEC, BLEEDING_EDGE_ARCHITECTURE, COMPLIANCE_EVIDENCE, EVALUATION_BENCHMARKS, GITHUB_PUBLISHING_GUIDE, QUICKSTART_MODEL_FLEET_DEPLOYMENT, bleeding_edge_future_adoption}.md` — none read.

**Lenses not applied at all:** `unsafe`/FFI/Objective-C memory safety; secrets hygiene (`Debug`, `zeroize`, constant-time); parser robustness and fuzzing; concurrency and clock misuse; PQC/HPKE/OHTTP/DPoP/Biscuit protocol design; QIF composition and delegation; prompt-injection paths; dependency advisories; MDM adapters and PPPC payloads; reproducible-build claims.

**Tools**

| Tool | Result |
|:---|:---|
| `git rev-parse`, `git status`, `git ls-files` on the Mac's mounted tree | Ran; 534 tracked files, clean |
| `cargo test --workspace --no-run` (cargo 1.97.0, Linux x86-64 scratch copy) | Failed at `enclave-core` (F-20). A scratch copy with two one-line edits was started and not observed to finish. **No test executed.** |
| `cargo clippy`, `cargo audit`, `cargo deny`, `cargo fuzz` | Not run |
| `lake build` | Not run (no Lean toolchain) |
| `swift build` | Not run (no Swift toolchain) |
| `verify-enclave.sh --ci-vm`, `check-release-no-simulation.sh`, `tests/checks.py` | Not run |
| `ripgrep` | Used throughout |

Nothing was executed on the bring-up Mac beyond read-only `git` and `grep` in the mounted folder. No file in the repository was modified; this report is the only file created. `tests/fable-poc/` was not created.

---

## 11. Addendum — second pass (2026-11-09, evening)

**Tree reviewed:** `HEAD` `b0aeaf7ea67d920ccc176f459f1d215247117e2d` **plus 59 uncommitted modified files** (the owner's fixes for sections 1–10 are in the working tree, not in a commit). Line numbers in this section refer to that working tree and will not match `7365a30`.

**Scope of this pass:** swarm admission (`admission.rs`, `cas_uri.rs`, `revocation.rs`, the request handler in `enclave-swarm-syncd/src/service.rs`); the agent runtime's decision path (`pdp.rs`, `authorize_tool_call` / `resolve` / `ingest_tool_output` in `service.rs`, `policies/depot.cedar`, `registry.rs::resolve`); custody `ceremony.rs` (all non-test code), the dispatch in custody `service.rs:949-1000`, and `DarwinSep::open` in `darwin_sep.rs`. Static only, as before; nothing was built or run.

**Not done in this pass:** I did not re-verify the fixes for F-01 … F-21. Two were touched incidentally and are recorded below as F-23 and F-24 because the fix is incomplete. Sections 1–10 are otherwise unchanged and describe `7365a30`. Still unread: `cedar_engine.rs`, `delegation.rs`, `heap.rs`, `a2a/`, `plan/`; `bao.rs`, `cas.rs`, `sanitizer.rs`, `seedgate.rs`, `transport/`; most of custody `service.rs` (`detokenize`, `enroll`, `handle_state`), `vault.rs`, `lease.rs`, `factors.rs`, and the rest of `darwin_sep.rs`.

### 11.1 New findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-22 | Tools absent from the MCP lock are authorised as A2 | Medium | Likely | Design | `crates/enclave-agent-runtime/src/registry.rs:191-213` |
| F-23 | `FlowGate` is now called but its result is discarded | Medium (assurance) | Likely | Implementation | `crates/enclave-agent-runtime/src/service.rs:559,630,811,812,895` |
| F-24 | F-06 partly fixed: ceremony path still sends no data and pins no key | High | Likely | Implementation | `ceremony.rs:451`, `egress_uds.rs:34,54`, `entry.rs:224` |
| F-25 | Offline-TTL lockdown is skipped when never refreshed and can be reset by replay | Medium | Likely | Implementation | `crates/enclave-swarm-syncd/src/service.rs:308,440-458` |
| F-26 | Custody mints DPoP proofs for any peer and any URL | Medium | Likely | Design | `crates/enclave-custody-vaultd/src/service.rs:960-972` |
| F-27 | `ns=` and `rekor=` in a CAS URI are parsed and never enforced; companion layers lightly checked | Low | Likely | Doc-drift | `cas_uri.rs:54-80`, `admission.rs:110-126` |
| F-28 | Any custody peer revokes all A2 leases before authorisation | Low | Likely | Implementation | `crates/enclave-custody-vaultd/src/service.rs:973-978` |
| F-29 | `clear_cooldown` sends an empty key blob | Low | Possible | Implementation | `ceremony.rs:191` |
| F-30 | Small fail-open and accounting items in swarm and ceremony | Low | Likely | Implementation | see text |
| F-31 | SEP epoch key is pinned by a file beside it and silently re-created when both are missing | Low | Likely | Design | `darwin_sep.rs:141-181` |

#### F-22 — Tools absent from the MCP lock are authorised as A2

`ToolRegistry::resolve` returns a synthetic entry for any `(server, tool)` it does not know: action class A2, `mutates_root: false`, sink clearance C1, no slot map, zero QIF cost, namespace `unannotated:{server}` (`registry.rs:191-213`). The Cedar baseline permits `InvokeTool` when the input label is at or below the sink clearance, taint is below 3 and the namespace matches the resource's own namespace (`policies/depot.cedar`, `tool-invoke-baseline`). The hardware rule only fires at action class 3 or above. `authorize_tool_call` does not call `verify_tools_list` (only `ingest_tool_output` does, `service.rs:586`).

Consequence: a tool the operator never annotated — including one a server adds after the lock was written — is treated as a non-destructive A2 call with public inputs, with no step-up, whatever it actually does. The system does not know the tool's real action class, and it resolves that uncertainty downward.

I did not read how Biscuit caveats constrain tool names; if every token enumerates permitted tools, that is the compensating control and this drops to Low.

*Fix:* deny unknown tools, or resolve them to A4 with `mutates_root: true`. *Validate:* extend `tests/conjunctive_pdp.rs` with a call to a tool name not in the lock and assert `Decision.allow == false`.

#### F-23 — `FlowGate` is called but its result is discarded

Seven of the eight new call sites are `let _ = st.flow_gate.on(…)`. Only `PlanAccepted` propagates an error (`service.rs:754`). `Pdp::authorize` never reads the gate's state, so a gate in `QuarantineAbort` does not stop the next tool call. `HwVerified` is raised whenever a decision is `allow` (`service.rs:557-560`), including A0–A2 calls that involved no hardware. The automaton now runs alongside the decision path without constraining it, so the Lean bridge still describes something the runtime does not depend on.

*Fix:* make `authorize_tool_call` require the gate to be in the expected state before calling the PDP and propagate every `on()` error; raise `HwVerified` only when `stepup.is_some()`. *Validate:* drive the service into `QuarantineAbort` (an illegal event) and assert the following `AuthorizeToolCall` fails.

#### F-24 — F-06 partly fixed

What changed: `UdsEgressGate::approve_chunk` now recomputes both hashes locally and compares them (`egress_uds.rs:96-110`), and a chunk can be passed. What did not:

- The ceremony still calls `g.approve(&d_jcs)` (`ceremony.rs:451`), which is `approve_chunk(d_jcs, &[])` (`egress_uds.rs:54`). No production caller of `approve_chunk` with data was found in the files read.
- The trait's default `approve_chunk` discards the chunk and calls `approve` (`ceremony.rs:57-60`), so any gate that does not override it silently ignores data.
- Production still constructs `UdsEgressGate::new(zk_sock)` (`entry.rs:224`), whose `zk_pubkey` is `None` (`egress_uds.rs:34`); `verify` therefore still accepts the signer embedded in the proof.

The factor `ZkEgressGate` is therefore still satisfied by a liveness-and-latch check.

#### F-25 — Offline-TTL lockdown

```rust
// crates/enclave-swarm-syncd/src/service.rs:307-309
fn offline_gate(st: &State, now: i64, class: Option<Classification>) -> EnclaveResult<()> {
    if let Some(t) = st.refreshed_at {
        if now.saturating_sub(t) > OFFLINE_TTL_S && class != Some(Classification::PublicL1) {
```

- When `refreshed_at` is `None` (bootstrapped, never refreshed) the gate passes. `lockdown()` at `:373` has the same shape. Freshness then rests on TUF `expires` alone.
- `TufRefresh` has no peer restriction and sets `refreshed_at = Some(now)` on success (`:458`). The TUF client accepts a timestamp whose version equals the stored one when the bytes are identical (`enclave-crypto/src/tuf.rs:653-666`). Any admitted peer can therefore re-submit the metadata the host already holds and restart the 168-hour clock without the host having contacted the repository.

*Fix:* treat `None` as stale; advance `refreshed_at` only when the timestamp version increases, or restrict `TufRefresh` to the fetch path inside UID 702 and root. *Validate:* unit test with the injectable wall clock (`start_with_wall_clock`): bootstrap, advance 169 h, `Resolve` a non-public target (must fail); refresh with identical bytes, advance 169 h (must still fail).

#### F-26 — Custody mints DPoP proofs for any peer and any URL

`VaultRequest::CreateDpopProof { htm, htu, access_token }` is handled before any peer check and passes all three fields to the SEP-backed signer (`service.rs:960-972`; real implementation at `darwin_sep.rs:294`). Every UID in `_enclave_custody_c` can obtain a proof, signed by the workload key, for an arbitrary method, URL and access-token hash. The daemon with network egress is among the intended callers, so a compromise of it yields proofs for any resource server that trusts this key.

*Fix:* restrict to the one UID that fetches; restrict `htu` to origins in the signed host configuration; rate-limit and journal. *Validate:* check group membership with `dscl . -read /Groups/_enclave_custody_c GroupMembership` on an installed VM; unit test that a 704 or 705 peer receives `EPERM`.

#### F-27 — CAS URI parameters and companion layers

`CasUri::parse` validates `ns=` and `rekor=` strictly (`cas_uri.rs:54-80`), and no other file in the crate reads either field. A reader of a `cas://…&rekor=N` URI would assume a transparency-log check happens. In `resolve`, companion safety layers are attached only when `eager_hydrate_required` is set, and a companion is accepted if any signed target has its hash — its own `revoked` flag is not consulted (`admission.rs:110-126`).

#### F-28 — Lease revocation before authorisation

```rust
// crates/enclave-custody-vaultd/src/service.rs:973-978
VaultRequest::Tamper(ev) => {
    if let Ok(mut c) = self.lock_ceremony() { c.leases.revoke_all(); }
    self.handle_state(peer, VaultRequest::Tamper(ev))
}
```

The root-only check is inside `handle_state` (`:1300`). A peer that is refused has already cleared every A2 lease, which forces a fresh Touch ID prompt for the next A2 call. Repeated, this is a way to generate prompts.

#### F-29 — `clear_cooldown` sends an empty key blob

`clear_cooldown` builds its prompt with `bio_key_blob: Vec::new()` (`ceremony.rs:191`). In the helper an empty blob selects the enrolment branch, which creates a new SEP key (`IntentSheet.swift:167`). The reply is then verified against the existing key (`ceremony.rs:193`) and cannot match. If so, a cooldown can only expire, never be cleared, and each attempt leaves a new key behind. Needs a Mac to confirm.

#### F-30 — Smaller items

- `swarm service.rs:459-465`: the host-config profile floor is applied only `if let Ok(…)`; a missing or unparsable signed host config leaves the previous, possibly lower, profile in force without an event.
- `swarm service.rs:347-351`: when the supervisor is unavailable, revocation logs `REVOCATION_UNENFORCED` and continues. The object is truncated regardless; processes holding it open are not terminated.
- `ceremony.rs:199-217`: the three-per-minute prompt allowance is spent before any factor is checked, including on lease hits that show no prompt. Any caller able to request step-ups can exhaust it.
- `ceremony.rs:271`: `Factor::SepWorkloadKey` is placed in `proven` unconditionally; nothing in the ceremony exercises that key.
- `pdp.rs:201-228,270,285`: `RwLock` guards are `unwrap()`ed. One panic while a guard is held poisons the lock and every later call panics; with `panic = "abort"` that is a daemon crash on each request.
- `agent service.rs:536-548`: the tool is resolved and the intent drafted under the lock, the lock is released for the custody ceremony, and the decision is then taken on the earlier snapshot. A policy swap in between is covered by the 60 s grace rule, not by re-resolution.

#### F-31 — SEP epoch key pinning

`DarwinSep::open` reads `epoch.sepkey` and `epoch.pub` from custody's state directory. If both are absent it creates a new key and writes both (`darwin_sep.rs:155-173`); if both are present it checks one against the other. The pin and the thing pinned live together, and the key's access control is `PrivateKeyUsage` only (`:167-168`), so whoever can write that directory can substitute a key pair they also hold, or delete both to force a new identity. Same class as F-14.

### 11.2 Checked and held

No finding after reading; this is what was checked, not a statement that the component is correct.

- **A3/A4 without a ceremony.** `step_up` is a caller-supplied flag (`agent service.rs:539`), so I checked what happens when it is false: `hw_grant` stays false and the Cedar rule `a3-a4-require-hardware-intent` forbids the call. `hw_grant`, `row_count`, `qif_mb` and the `ToolResource` are all built server-side in `resolve` from the registry, not taken from the request.
- **Conjunction.** `Decision.allow` is `cedar_allow && biscuit_allow`; a Biscuit failure still evaluates Cedar but cannot produce an allow (`pdp.rs:333-337`).
- **Argument binding.** Arguments must be a JCS-canonical object and re-canonicalise to the same bytes (`agent service.rs:475-481`); the Biscuit context binds their BLAKE3 (`pdp.rs:254`).
- **Arbitrary hashes are not resolved.** `lookup` requires the URI's root to equal the signed target's `blake3` and rejects revoked targets (`admission.rs:38-54`); `admit` verifies length, SHA-256 and BLAKE3 against signed metadata before the sanitiser and the store (`admission.rs:67`, `tuf.rs:877-889`).
- **CAS URI parsing** is strict about scheme, hex length, parameter order and unknown parameters.
- **Profile floor on resolve** is enforced before file descriptors are attached (`swarm service.rs:494-503`).
- **Bootstrap** of the TUF root is root-only and one-shot (`swarm service.rs:420-431`).
- **Ceremony chaining.** The YubiKey client-data hash covers `d_JCS ‖ σ_SEP ‖ t_start` (`ceremony.rs:388-392`); AAGUID and MDS status are checked before the assertion; the 10 s budget and single-flight are enforced; the final `need ⊆ proven` check is present.
- **Step-up requester.** `authorize_intent` accepts only UID 704 (`custody service.rs:988`).

---

## 12. Addendum — third pass (2026-11-09, evening)

**Tree:** same as section 11 (`b0aeaf7` plus uncommitted changes). Static only.

**Read in this pass:** custody `service.rs:1016-1165` (`detokenize`, `enroll`) and the `HumanDisplay` implementations; `vault.rs:419-459`; `enclave-swarm-syncd/src/cas.rs` (all non-test code); `enclave-model-runnerd/src/safetensors.rs` (all non-test code) and `sanitizer.rs::check_safetensors` (first 45 lines); `enclave-agent-runtime/src/delegation.rs` (all); the caveat templates in `enclave-crypto/src/pop_biscuit.rs:267-354`.

**Still unread after three passes:** `cedar_engine.rs`, `heap.rs`, `context_dag.rs`, `a2a/`, `plan/`, `turn.rs`, `tools.rs`; `bao.rs`, `fastcdc.rs`, `fuse.rs`, `seedgate.rs`, `snapshot.rs`, `governance.rs`, `outbox.rs`, the rest of `sanitizer.rs`, all of `transport/`; custody `handle_state`, `vault.rs` beyond `detokenize`, `lease.rs`, `factors.rs`, `oidc.rs`, `zeroizer.rs`, `ctap/` except `assertion.rs`, `darwin_sep.rs` beyond `open`; the whole model runner except the safetensors parser; the ZK AIRs and `rollup.rs`; `hpke_envelope.rs`, `ohttp.rs`, `pqc.rs`, `dpop.rs`, most of `pop_biscuit.rs`; `enclave-client-gateway`, `ledger-gateway`, `mcp-enclave` CLI, MDM adapters, `packaging/pkg`, the specifications. The lenses listed as not applied in section 10 are still not applied.

### 12.1 New findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-32 | The values released by `Detokenize` are not bound to the approved intent | Medium | Likely | Design | `crates/enclave-custody-vaultd/src/service.rs:1016-1062`, `vault.rs:434-450` |
| F-33 | Enrolment accepts the helper's biometric key without proof of possession, with silent fallbacks | Medium | Likely | Implementation | `custody service.rs:1104-1136` |
| F-34 | Tool-call QIF cost is never charged; sub-agent delegation accounting is not wired | Medium | Likely | Design / Doc-drift | `pdp.rs:387`, `delegation.rs:75,118`, `agent service.rs:758` |
| F-35 | Root capability token carries no tool restriction | Low (raises F-22) | Likely | Design | `crates/enclave-crypto/src/pop_biscuit.rs:278-281,351` |
| F-36 | CAS: whole-artifact reads per resolve; one bad manifest stops revocation | Low | Likely | Implementation | `cas.rs:137-170,204-213,246-251` |
| F-37 | Detokenize reports delivery when nothing was displayed; enrolment mutates state before it can fail | Low | Likely | Implementation | `custody service.rs:263-273,1064-1069,1132-1151` |

#### F-32 — Released values are not bound to the approved intent

`VaultRequest::Detokenize { surrogates, draft }` carries the surrogate list beside the draft. The ceremony runs on an intent built from `draft` alone (`service.rs:1037,1046`). `Vault::detokenize` then checks:

```rust
// crates/enclave-custody-vaultd/src/vault.rs:434-450
if grant.d_jcs != intent.d_jcs()? { fail!(EACCES, "GRANT_INTENT_MISMATCH"); }
grant.consume()?;
...
if surrogates.len() as u64 > grant.row_count_bound { fail!(EACCES, "ROW_COUNT_EXCEEDS_GRANT", ...) }
```

The first comparison is the grant against the intent it was just issued for. Nothing compares `surrogates` with `canonical_arguments_blake3` or any other field under `d_JCS`. The human approves "tool T, up to N rows"; which N records are opened is chosen by the requester and is not part of what was signed.

The plaintext goes to the helper display, not back to the caller (`service.rs:1064`, response is a row count), so this is not a read primitive for UID 704. It is a second way in which the approval does not determine the action (compare F-08).

*Fix:* require `blake3(JCS(sorted surrogates)) == intent.canonical_arguments_blake3`, or add a dedicated `surrogates_blake3` field to the intent. *Validate:* extend `tests/chained_ceremony.rs`: obtain a grant for surrogate A, submit surrogate B with the same draft; must fail after the fix.

#### F-33 — Enrolment trust in the helper reply

In `enroll` (`service.rs:1104-1136`):

- The `Approved` outcome is destructured for `enrolled_pubkey` and `enrolled_blob` and its signature is ignored. `verify_approval` is not called. Nothing shows that the holder of the returned public key signed this enrolment's nonce.
- `enrolled_pubkey.unwrap_or(epoch_pub)` and `enrolled_blob.unwrap_or_else(|| vec![0xEE; 32])`: if the helper returns no key, custody records its own non-biometric epoch key as the biometric key, with a placeholder blob, and reports success.
- `if let Ok(vk) = VerifyingKey::from_sec1_bytes(&bio_pub) { c.hw.sep_bio_key = vk; }`: an unparsable key leaves the previous in-memory key in place while the unparsable bytes are sealed to disk as the enrolled key (`:1154-1161`).
- The enrolment prompt uses a constant `d_jcs` of `0xEE…` (`:1099`).

Enrolment is root-initiated and the helper's code identity is checked, so this needs a faulty or subverted helper. The effect is that the Touch ID factor can end up bound to a key that is not biometric-gated, or to nothing usable, without an error.

*Fix:* require both fields; verify the outcome's signature over `d_jcs ‖ nonce ‖ t_start` under the returned key before accepting it; fail on parse error. *Validate:* unit test with a scripted provider returning `Approved` with `enrolled_pubkey: None`; must fail.

#### F-34 — QIF accounting on the tool path and across sub-agents

- The only `ledger.charge` in the agent runtime is in `Pdp::declassify_enum` (`pdp.rs:387`). `authorize_tool_call` passes `tool.spec.qif_mb_per_call` into the Cedar context and the Biscuit facts and never charges it. The Biscuit root check is per call: `qif_call_millibits($mb), total_qif_budget_millibits($t), $mb <= $t` (`pop_biscuit.rs:281`). A holder can make any number of calls each within the cap.
- `DelegationManager::spawn` (`delegation.rs:75`) and `record_call` (`:118`) have no caller in the service; only `mint_root` is used (`agent service.rs:758`). The 64-call tree budget and the "children's slices sum to at most the parent's" rule therefore run only in tests. Biscuit attenuation is an offline operation any holder can perform, so child tokens can exist without the manager ever seeing them.
- In `spawn`, the slice taken from the parent is `caveats.max_qif_call_millibits`, a per-call cap, used as if it were the child's total (`delegation.rs:91-92`). Even when wired, the sum it conserves is not the quantity that leaks.

*Fix:* charge the ledger on every allowed tool call, keyed by the chain root; have the PDP refuse tokens whose chain id is unknown to the manager; track cumulative spend per node. *Validate:* test that the (K+1)-th call fails when K calls of cost c exhaust a budget of K·c.

#### F-35 — Root token carries no tool restriction

`mint_root` sets `max_c_clearance: 4` (`delegation.rs:56`) and the authority block checks only clearance and the per-call QIF cap (`pop_biscuit.rs:278-281`). The `tool($t), [...].contains($t)` check exists only in attenuation blocks (`:351`). A depth-0 token therefore authorises every tool, so Biscuit is not a compensating control for F-22, which stays at Medium.

#### F-36 — CAS robustness

- `open_readonly` re-reads the whole object into memory and hashes it on every `Resolve`; on first use `get` assembles the whole artifact in memory (`cas.rs:137-170`). For multi-gigabyte weights this sits against the daemon's RSS ceiling. `Admit` takes the artifact in one IPC frame (`MAX_FRAME` is 1 MiB by default in `ipc.rs:34`; I did not read the per-daemon override at `ipc.rs:66`). I could not find, in the code read, a path by which a real model reaches the store other than the stub in F-13. Treat that as a question for the unread `transport/` code.
- `gc` propagates the first manifest parse error (`cas.rs:208`), and `revoke` calls `gc`. One unreadable manifest stops every later revocation from completing.
- `shred_file` opens its path for writing without `O_NOFOLLOW` (`cas.rs:246-251`). Only UID 702 writes that directory, so this matters only in combination with F-13.

#### F-37 — Delivery reporting and enrolment ordering

- `HelperDisplay::show` does nothing when its stream is `None` and ignores every write error (`service.rs:263-273`). `detokenize` then journals `DETOKENIZE` and returns `Delivered { rows }` (`:1064-1069`). The single-use grant is spent and the audit trail records a disclosure that may not have reached a screen — or, read the other way, the trail cannot distinguish shown from not shown.
- `enroll` sets `c.hw.credential` and the biometric key (`:1132-1136`) before `vault.reenroll` and the sealed save (`:1142-1161`). A failure in between leaves the process reporting `ALREADY_ENROLLED` with a vault that was not re-keyed.

### 12.2 Checked and held

- **Safetensors parser differential.** The admission sanitiser rejects duplicate keys (`NoDupMap`), unknown entry fields, excess nesting and oversized headers before the store (`sanitizer.rs:151-195`). The runner's parser (`safetensors.rs:45-112`) is more lenient but uses checked multiplication for shapes, bounds-checks slices with `get`, and rejects non-finite values. The one unchecked addition is `base + b` at `:99`; with `overflow-checks = true` and `panic = "abort"` in the release profile (`Cargo.toml:92,95`) a header that bypassed the sanitiser could abort the runner there. I did not read the rest of the sanitiser to confirm it bounds `data_offsets`.
- **CAS read path.** `get` verifies each chunk's length and BLAKE3, then the Bao root and SHA-256 of the whole (`cas.rs:141-150`); a cached object is re-hashed before its descriptor is handed out (`:164-168`).
- **Detokenize caller and grant.** Only UID 704 or root may call (`service.rs:1022`); the grant is single-use (`ceremony.rs:137-142`); the row bound is enforced; plaintext is not returned to the caller.
- **Enrolment** is root-only, refused in L1, and refused when a credential already exists (`service.rs:1072-1089`).
- **Sign-count persistence** happens whether or not the ceremony succeeds (`service.rs:1045-1047`), which is the right order for clone detection.

---

## 13. Addendum — fourth pass: swarm transport and Bao (2026-11-09, evening)

**Tree:** as sections 11–12. Static only.

**Read:** `enclave-swarm-syncd/src/bao.rs` (all non-test code); `transport/iroh.rs:108-235`; `transport/r2.rs:83-166`; `transport/ohttp_fetch.rs:27-60,138-390`; `outbox.rs:270-300`; call-site searches across the workspace for every public item in `transport/` and `seedgate.rs`. **Not read:** `transport/{quota,qos,receipt,constant_time}.rs`, `seedgate.rs`, `fastcdc.rs`, `fuse.rs`, `snapshot.rs`, `governance.rs`, the rest of `outbox.rs` and `ohttp_fetch.rs`, and `enclave-crypto/src/ohttp.rs`.

### 13.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-38 | None of the three model transports is called by the daemon | High | Likely | Doc-drift / Design | `transport/{iroh,r2,ohttp_fetch}.rs`, `seedgate.rs` |
| F-39 | L2 peer serving: token checked for presence only; identity is a request field | High (latent) | Likely | Implementation | `transport/iroh.rs:117-133` |
| F-40 | ORAS/R2 client: cleartext TCP with bearer token, unbounded read, unverified blob | High (latent) | Likely | Implementation | `transport/r2.rs:83-166` |
| F-41 | Transport slice nonce depends only on the slice index; no associated data | Medium (latent) | Possible | Crypto design | `transport/ohttp_fetch.rs:142-171` |
| F-42 | Relay response read without bound; whole artifact held in memory several times | Low | Likely | Implementation | `transport/ohttp_fetch.rs:331-365`, `bao.rs:55-84` |
| F-43 | L3 zero-listener assertion appears to pass when the kernel query returns nothing | Low | Possible | Implementation | `transport/ohttp_fetch.rs:27-60` |

"Latent" means the code is not reachable from the shipped daemon today (F-38); the severity is what it would be once wired.

#### F-38 — The transports are not wired

A workspace search for callers, excluding each item's own file and tests, found:

- `L2SwarmNode` (`iroh.rs`): none.
- `OrasClient`, `fetch_manifest`, `fetch_blob` (`r2.rs`): none.
- `fetch_and_commit_l3` (`ohttp_fetch.rs:269`): none. The service uses only `assert_l3_zero_listeners` (`service.rs:240`).
- `SeedGateFSM::new`: tests only. `quota`, `qos`, `receipt`, `constant_time`: no reference outside `transport/`.

The daemon's request handler (section 11) offers `Admit { target, bytes }` over IPC and nothing that fetches. Together with F-13 and F-36 this answers the question left open in section 12: in the code I have read, **no production path downloads a model**. L1 (R2), L2 (swarm) and L3 (OHTTP relay) distribution exist as tested library functions. `cas.sb` nevertheless grants the daemon outbound TCP/UDP 443 and inbound UDP 4433.

What this changes: the supply-chain properties claimed for transport (constant-time unavailability frames, poison receipts, seed gating, quotas) are properties of code that does not run. The network allowances in the sandbox currently serve only the outbox.

*Validate:* on an installed VM, request hydration of a real target in each profile and capture traffic from UID 702 (`nettop -p $(pgrep enclave-swarm-syncd)` or a pf log rule). Compare what arrives in `/opt/enterprise/enclave/cas` with the published artifact.

#### F-39 — L2 peer serving

```rust
// crates/enclave-swarm-syncd/src/transport/iroh.rs:117-133
let is_authorized = self.authorized_peers.lock().unwrap().contains(&req.client_node_id);
let can_seed = self.seed_gate.lock().unwrap().can_seed();
let has_valid_token = req.pop_biscuit_token.is_some() && is_authorized && can_seed;
```

- `pop_biscuit_token` is tested for `is_some()`. Its bytes are never parsed or verified. The module's own test passes `Some(vec![1, 2, 3])` (`iroh.rs:258`).
- `client_node_id` is a field of the request. Nothing in `handle_request` ties it to the connection or to a signature. Node ids are public keys, so they are not secret.

Once wired as written, anyone who can reach the node and knows one allow-listed public key receives weight slices. For a lab, weight confidentiality is the asset.

*Fix:* take the peer identity from the authenticated transport (QUIC/TLS peer key), not the message; verify the token with `enclave_crypto::pop_biscuit` against that identity and the requested root. *Validate:* unit test with an allow-listed id and a garbage token must return the unavailable frame.

#### F-40 — ORAS/R2 client

`OrasClient::http_get` takes a `&mut TcpStream` and writes an HTTP/1.1 request to it, including `Authorization: Bearer {token}` (`r2.rs:83-101`). The crate has no TLS dependency (`rustls` appears only in `enclave-agent-runtime`). Further:

- `read_to_end` into a `Vec` with no limit (`:106-109`); no `Content-Length` or chunked-encoding handling.
- `fetch_blob` returns the body without comparing it to `digest` (`:158-165`). Verification would have to happen in a caller that does not exist yet.
- `digest` and `repository` are interpolated into the request line (`:159`). A digest string taken from a fetched manifest that contains CR/LF would add request headers.

Integrity would still be caught later if the result went through `admit` (TUF hashes). The bearer token and the fact of the request are exposed to the network path regardless.

*Fix:* use a TLS client with pinned roots, cap response size from signed metadata, verify the digest in `fetch_blob`, validate digest syntax (`sha256:[0-9a-f]{64}`).

#### F-41 — Slice nonce and associated data

```rust
// crates/enclave-swarm-syncd/src/transport/ohttp_fetch.rs:142-147
pub fn slice_nonce(slice_idx: u64) -> [u8; 24] {
    let derived = blake3::derive_key("enclave-cas-xchacha-nonce-v1", &slice_idx.to_le_bytes());
```

The XChaCha20-Poly1305 nonce for slice *i* is a fixed function of *i*. `encrypt_slice` passes no associated data (`:150-161`). This is safe only if every DEK encrypts exactly one artifact, once. If a DEK is ever reused — a second artifact, or a re-issued version of the same one — slice *i* of both share key and nonce, which discloses the XOR of the plaintexts and allows forgery of that slice's tag.

I could not find where the DEK comes from; `L3FetchTarget.dek` is supplied by a caller that does not exist (F-38). Hence `Possible`.

*Fix:* derive the nonce (or better, a per-artifact subkey) from the artifact's plaintext root as well as the index, and bind root, index and a final-slice flag as associated data. *Validate:* state the DEK-uniqueness rule in FS-702 and add a test that packaging two different artifacts under one DEK is refused.

#### F-42 — Unbounded and repeated buffering

`fetch_and_commit_l3_inner` reads the relay's whole response with `read_to_end` (`:331-334`), takes the ciphertext length from the first eight body bytes (`:349`), and then holds, at once: the response, the verified slices (`bao.rs:71-83` copies every leaf), the decrypted plaintext, and the copy made by `store.put`. The relay is not a trusted party in the OHTTP model, and it can make the daemon allocate until it hits its RSS ceiling. For real weights the honest case does the same.

The length field is attacker-supplied but harmless on its own: a wrong value makes Bao verification fail.

#### F-43 — Zero-listener assertion

In the lines read (`:27-60`), the check is nested under `if need > 0 { … if got > 0 { … } }`. If `proc_pidinfo(PROC_PIDLISTFDS)` returns zero or an error — for example because the Seatbelt profile does not permit it — no descriptor is inspected. I did not read the tail of the function to see what it returns in that case. It also relies on a hand-written size (`792`) for `struct socket_fdinfo` and numeric constants for descriptor type and flavour.

*Validate on a Mac:* run the daemon under `cas.sb` with a deliberately opened listening socket and confirm `L3` start-up is refused; log `need` and `got`.

### 13.2 Checked and held

- **Bao verification.** `verify_bao_stream` decodes against the expected root with the tree geometry for the stated size, and maps any decode error to `BAO_SLICE_CORRUPT` (`bao.rs:55-84`). The module has tests for mid-stream corruption, truncation and a wrong root (`bao.rs:116-155`); I did not run them.
- **L3 fetch ordering.** Ciphertext is Bao-verified before any slice is decrypted; the decrypted artifact's Bao root is compared with the expected plaintext root; `store.put`'s root is compared again before a descriptor is returned (`ohttp_fetch.rs:231-246,360-365`).
- **Poisoned slices.** A slice whose BLAKE3 does not match is rejected, the peer is removed from the allow-list, and a signed receipt is produced (`iroh.rs:196-219`). Where `expected_slice_hash` comes from was not traced.
- **Unavailable frames** are padded to a fixed time budget on every refusal branch (`iroh.rs:141-160`).

---

## 14. Addendum — fifth pass: outbox, FUSE, governance, OHTTP (2026-11-09, evening)

**Tree:** as sections 11–13. Static only.

**Read:** `enclave-swarm-syncd/src/fuse.rs` (all non-test code); `outbox.rs:40-325`; `governance.rs:20-280`; `enclave-crypto/src/ohttp.rs:20-330`; `pqc.rs:737-751`; workspace call-site searches for `OutboxDrainer`, `TcpOutboxTransport`, `mount_l1`, `snapshot::`. **Not read:** `seedgate.rs`, `snapshot.rs`, `fastcdc.rs`, `governance.rs:280-end`, the classical branch tail of `ohttp.rs`, and the rest of `pqc.rs` (the hybrid KEM combiner itself).

### 14.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-44 | OHTTP is implemented for requests only; responses are neither encrypted nor authenticated | Medium (latent) | Likely | Crypto design / Doc-drift | `enclave-crypto/src/ohttp.rs:211,263`; `transport/ohttp_fetch.rs:336-352`; `outbox.rs:311-322` |
| F-45 | Compliance outbox: not wired; an unauthenticated "200" deletes the queued frame; no retry bound | Medium (latent) | Likely | Implementation | `enclave-swarm-syncd/src/outbox.rs:126,215-244,311-322` |
| F-46 | FUSE-T lazy mount is a stub; three different loopback-fence rule sets exist | Low | Likely | Doc-drift | `fuse.rs:95-153`, `governance.rs:142-148`, `crates/mcp-enclave/src/pf.rs:73-82` |
| F-47 | Peer table Sybil key, identity uniqueness and shard are weak | Low (latent) | Likely | Design | `governance.rs:164-204` |
| F-48 | Sender chooses hybrid or classical KEM from key length alone | Low | Possible | Crypto design | `ohttp.rs:133-150,211-240` |

#### F-44 — Request-only OHTTP

`ohttp.rs` exports `encapsulate` (`:211`) and `decapsulate` (`:263`) for requests. There is no response-side function: nothing derives a response key from the request context, and a search of the file for "response" or "export" finds none. The two clients confirm it:

- `fetch_and_commit_l3_inner` takes the relay's HTTP body and parses it directly as `ciphertext_len ‖ bao_stream` (`ohttp_fetch.rs:336-352`).
- `TcpOutboxTransport::transmit` accepts any reply whose header starts with `HTTP/1.1 200` (`outbox.rs:319-322`).

Consequences once these paths are wired:

- **Linkability in L3.** The relay sees the client's address and the response. The response is the DEK-encrypted artifact stream, whose length and Bao root identify the artifact. The property OHTTP is used for — the relay cannot tell what a given client fetched — does not hold for the response half.
- **Unauthenticated acknowledgement.** Whoever answers the TCP connection can say "200". See F-45.

Artifact confidentiality and integrity do not depend on this (DEK encryption, Bao, plaintext root check).

*Fix:* implement RFC 9458 response encapsulation (export a secret from the request context, derive the response key and nonce, AEAD the response) and require a valid encapsulated response before treating a request as acknowledged. Pad responses if artifact size must not leak.

#### F-45 — Compliance outbox

- `OutboxDrainer`, `drain_once` and `TcpOutboxTransport::new` have no caller outside `outbox.rs` and tests. Nothing in the daemon drains the outbox, so compliance rollups written for uplink are not sent.
- When wired as written: a frame is removed from disk as soon as `transmit` returns `Ok` (`:228-233`), and `transmit` returns `Ok` on an unauthenticated plaintext `200` (F-44). An on-path party can acknowledge and discard audit evidence.
- `max_retries` is stored (`:126`) and never read. `drain_once` stops at the first failure (`:235-243`) and files are sent in sorted order, so one frame the gateway always refuses blocks every later frame indefinitely.
- `let _ = fs::remove_file(file_path)` (`:231`): if removal fails the frame is counted as drained and will be sent again next time.
- Errors go to `eprintln!`, not the audit journal.

*Validate after wiring:* point the transport at a listener that returns `200` without forwarding; the frame must stay queued.

#### F-46 — FUSE-T

`mount_l1` checks policy and then returns an `L1FuseMount` value; it performs no mount (`fuse.rs:95-130`), is behind the `l1-fuse` feature, and has no caller. Lazy mounting is therefore not implemented.

The loopback fence for port 2049 is generated in three places with different rules: `fuse.rs:134-153` (block one UID, pass root, block the rest, both address families), `governance.rs:142-148` (pass root on IPv4 only, block the rest; IPv6 blocked for everyone including root), and `pf.rs:73-82` (hard-coded UID 501). Only one can be what is installed; the others are documentation that disagrees with it.

#### F-47 — Peer table

`sybil_key` keys IPv4 peers by full address (`governance.rs:164-166`), so a single /24 yields 254 admissible peers against a table of 32. The peer `id` is stored as a value and not checked for uniqueness, so one node identity can occupy several slots from different addresses. The `shard` compared in `same_shard` is passed in by the caller; I did not find where it is derived from an authenticated credential. `PeerTable` is used only by the unwired L2 node.

#### F-48 — Suite selection on the sending side

`KeyConfig::parse` accepts either a hybrid key or a 32-byte X25519 key (`ohttp.rs:139-149`) and `encapsulate` branches on the length (`:212,238`). The receiver refuses a classical request when its own key is hybrid (`:280-288`), which is correct. The sender has no policy input: if the key configuration it is given is classical, it sends classically, in any profile. Whether that matters depends on where the key configuration comes from (not traced). For L3 the sender should refuse a classical configuration outright.

### 14.2 Checked and held

- **Request decapsulation.** Key id, KDF id and AEAD id are checked before use; unknown KEM ids are rejected; lengths are checked before slicing; the hybrid shared secret is zeroized after key derivation (`ohttp.rs:263-312`).
- **Receiver-side downgrade.** `enforce_handshake_suite` rejects a classical offer when hybrid is required (`pqc.rs:737-751`).
- **Header and encapsulated key are bound** into the hybrid path's key derivation (salt and info), so the empty AEAD associated data is not by itself a gap (`ohttp.rs:194-207`).
- **Binary HTTP parsing** uses bounds-checked slicing throughout (`ohttp.rs:53-110`).
- **Seeding policy.** `may_seed` refuses in L3, refuses when the licence forbids it, and restricts L1 to public artifacts (`governance.rs:107-123`); the service calls it (`service.rs:552`).

### 14.3 Running tally of unwired subsystems

Found by call-site search across passes; each has tests and no production caller.

| Subsystem | Where | Section |
|:---|:---|:---|
| Quarantine recovery (`unquarantine_*`) | `enclave-zk-auditor/src/quarantine.rs` | 3 (F-03; not re-checked after the owner's fixes) |
| Custody k-of-n verifier (`verify_quorum`) | `enclave-custody-vaultd/src/quorum.rs` | 3 (F-17; not re-checked) |
| Streaming egress proxy (`ToolEgressProxy`) | `enclave-tool-host/src/proxy.rs` | 3 (F-06; not re-checked) |
| Sub-agent delegation (`spawn`, `record_call`) | `enclave-agent-runtime/src/delegation.rs` | 12 (F-34) |
| L1 R2/ORAS fetch | `transport/r2.rs` | 13 (F-38) |
| L2 swarm node, seed gate, quota, QoS, receipts | `transport/iroh.rs`, `seedgate.rs`, `transport/*` | 13 (F-38) |
| L3 OHTTP fetch | `transport/ohttp_fetch.rs` | 13 (F-38) |
| Compliance outbox drain | `outbox.rs` | 14 (F-45) |
| FUSE-T lazy mount | `fuse.rs` | 14 (F-46) |
| Snapshot | `snapshot.rs` (no `snapshot::` reference found; file not read) | 14 |

---

## 15. Addendum — sixth pass: rest of the swarm crate (2026-11-09, evening)

**Tree:** as sections 11–14. Static only; nothing was executed.

**Read:** `sanitizer.rs` (all non-test code, lines 20–530); `service.rs:520-627` (the `Fetch`, `SeedDecision`, `FetchHostConfig`, `FetchTarget`, `RelayRollup`, `Wipe` arms); `config.rs` (all); `seedgate.rs:60-180`; `fastcdc.rs:14-100`; `entry.rs` (option handling); signatures only in `snapshot.rs`.

**Swarm crate coverage after six passes.** Read fully or nearly so: `admission.rs`, `bao.rs`, `cas.rs`, `cas_uri.rs`, `config.rs`, `fastcdc.rs`, `fuse.rs`, `revocation.rs`, `sanitizer.rs`. Read in large part: `service.rs` (300–627; not `start_with_wall_clock` 193–300), `governance.rs` (20–280), `outbox.rs` (40–325), `seedgate.rs` (60–180), `transport/iroh.rs`, `transport/r2.rs`, `transport/ohttp_fetch.rs`. Not read: `snapshot.rs` bodies, `transport/{quota,qos,receipt,constant_time}.rs`, `lib.rs`, `main.rs`, all `tests/`.

**A fact that bounds every sanitizer finding below.** `admit` calls `tuf.verify_target(target, bytes, now)` before any sanitizer (`admission.rs:67`). Bytes reach the sanitizer only if their length, SHA-256 and BLAKE3 match threshold-signed TUF metadata. The adversary for F-49 to F-53 is therefore a malicious or compromised weight publisher or signing quorum (the review brief lists "malicious model-weight publisher" as a class to consider), not a network attacker or a peer daemon.

### 15.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-49 | Core ML custom-layer check can be skipped: errors in nested messages are swallowed | Medium | Likely (walker) / Possible (Core ML side) | Implementation | `sanitizer.rs:334-394` |
| F-50 | `proto_walk` re-parses each failing sub-message; work doubles per nesting level | Low | Likely | Implementation | `sanitizer.rs:378-384` |
| F-51 | ZIP check trusts the central directory; local headers and unlisted entries are not examined | Medium | Possible | Implementation | `sanitizer.rs:397-494` |
| F-52 | Unchecked index in the ZIP walk; entry loop not confined to the directory region | Low | Likely | Implementation | `sanitizer.rs:418-422,491` |
| F-53 | Format gate is a deny-list keyed on file-name suffix and first bytes | Low–Medium | Likely | Design | `admission.rs:77-84`, `sanitizer.rs:48-79` |
| F-54 | `RelayRollup` accepts frames from any peer; gateway key is an unsigned option that the plist never passes | Medium (latent) | Likely | Implementation / Doc-drift | `service.rs:577-610`, `entry.rs:17` |
| F-55 | `Fetch` loads the whole artifact before its size check; `FetchTarget` has no size cap | Low | Likely | Implementation | `service.rs:522-541,566-575`, `config.rs:21-27` |
| F-56 | Three stubs that report more than they do | Low | Likely | Doc-drift | `service.rs:612-619`, `seedgate.rs:63-76`, `sanitizer.rs:37-45` |

#### F-49 — Custom-layer check can be skipped

**What the code does.** `proto_walk` treats the bytes as a generic protobuf message. For every length-delimited field it (a) fails if the field number is 500, then (b) recursively walks the field's bytes as if they were a message:

```rust
// crates/enclave-swarm-syncd/src/sanitizer.rs:370-387
if field == 500 { fail!(EACCES, "COREML_CUSTOM_LAYER", ...); }
if let Ok(d) = proto_walk(sub, depth + 1) {
    max = max.max(d);
} else if let Err(e) = proto_walk(sub, depth + 1) {
    if e.is("PROTOBUF_TOO_DEEP") || e.is("COREML_CUSTOM_LAYER") { return Err(e); }
}
i += l;
...
_ => fail!(EINVAL, "PROTOBUF_MALFORMED"),   // wire types 3, 4, 6, 7
```

**Why this is a gap.** Any error from a nested walk other than the two named ones is discarded and the walk continues with the next sibling. That is deliberate — strings and tensors are also length-delimited and will not parse as messages — but it means a nested message is only inspected up to the first thing the walker cannot parse. The walker rejects wire types 3 and 4 (start-group / end-group). A conforming protobuf decoder does not: it skips an unknown group as an unknown field.

**Notes for validation.**

1. Precondition: a `.mlmodel` inside an admitted `.mlpackage`, i.e. signed by the publisher.
2. Structure to test: a nested message (anything below the top level, e.g. the neural-network message) that contains an unknown field encoded as a group, placed *before* the field that holds the layer list; the layer list contains a layer using field 500.
3. Expected today: the nested walk hits the group, returns `PROTOBUF_MALFORMED`, the parent discards it, and `check_mlpackage_zip` returns `Ok`.
4. The top level is different: an error there propagates (`sanitizer.rs:487`, `proto_walk(data, 0)?`), so the unknown field must sit at depth ≥ 1.
5. Unverified half: that Core ML's own decoder accepts such a file and instantiates the custom layer. Check on a Mac with `coremltools` by round-tripping a model with an injected unknown group and loading it.
6. Related false-negative shapes worth testing with the same harness: field 500 nested inside bytes that are skipped for any other reason (e.g. a preceding field with wire type 6 or 7).
7. Related false-positive: field number 500 with wire type 2 is rejected at *every* depth and in every message type, and random tensor bytes that happen to decode as 17 nested messages produce `PROTOBUF_TOO_DEEP`. Legitimate models may be refused.

**Impact.** The custom-layer rule is the control that stops a model package from naming host code to run during inference. Its practical weight depends on whether the runner process contains any class a custom layer could bind to; I did not read the Core ML backend. Rated Medium because the control can be bypassed, not because an end-to-end effect was shown.

**Fix.** Decode against the Core ML schema (generated types) and walk only real message fields; or, minimally, make the generic walker skip groups correctly and treat *any* nested error inside a field that the schema says is a message as fatal.

#### F-50 — Doubling work per level

In the snippet above a failing sub-message is walked twice: once in the `if let Ok`, again in the `else if let Err`. A failure at depth *d* is therefore evaluated 2^d times, up to `MAX_PROTO_DEPTH = 16`, i.e. about 65 000 passes over the innermost bytes. `handle` holds the service's state mutex for the whole request (`service.rs:380`), so the daemon is unresponsive meanwhile.

*Fix:* bind the result once (`match proto_walk(sub, depth + 1) { … }`). *Validate:* time `proto_walk` on a 16-deep nest whose innermost payload is a few megabytes of bytes that fail to parse; expect seconds to minutes before the fix and milliseconds after.

#### F-51 — ZIP: central directory only

`check_mlpackage_zip` locates the end-of-central-directory record, iterates the central directory, and for each entry scans `z[ds .. ds + csize]`, where `csize` comes from the central directory and `ds` from the local header's name and extra lengths (`sanitizer.rs:472-483`). It verifies that the local header's *name* matches. It does not compare, or look at:

| Not checked | Where it would be | Consequence if the eventual extractor disagrees |
|:---|:---|:---|
| Local header compression method and sizes | `lho + 8`, `lho + 18`, `lho + 22` | An extractor that trusts local headers reads different bytes from those scanned |
| General-purpose flags (encryption, data descriptor) | `p + 8`, `lho + 6` | Same |
| CRC-32 | `p + 16` | Corruption or substitution is not detected at this layer (TUF hashes cover the whole file, so this is a differential issue, not an integrity one) |
| Local entries not listed in the central directory | anywhere before `cd_off` | A streaming extractor yields files that were never scanned |
| Overlap between entries, or between entries and the directory | — | Same data scanned under one name, extracted under another |
| Symlink mode when "version made by" host is not 3 | `sanitizer.rs:438` | A symlink entry written with another host id passes |
| Case and Unicode-normalisation collisions in names | `check_member_name`, `:317-330` | On a case-insensitive APFS volume two entries can land on one path |

`Possible`, not `Likely`: I found no code that extracts an `.mlpackage` (`enclave-model-runnerd` mentions the format only at `manifest.rs:344`). The risk materialises only when an extractor exists, and then depends on which library it is.

*Fix:* after the directory walk, require that the local entries, in order, exactly tile `[0, cd_off)` and that each local header's method, flags, sizes and CRC equal the directory's; compute and check CRC; reject entries with flag bits 0 or 3 set; reject symlink mode regardless of host id; case-fold and NFC-normalise names and reject duplicates. Use the same parser for extraction as for checking.

*Validate:* build archives with (a) an extra local entry not in the directory, (b) a local header claiming deflate while the directory says stored, (c) a symlink entry with host id 0; each must be rejected.

#### F-52 — Unchecked index and unbounded entry walk

```rust
// crates/enclave-swarm-syncd/src/sanitizer.rs:418-422
for _ in 0..entries {
    if le32(z, p)? != 0x0201_4b50 { fail!(EINVAL, "ZIP_CD_SIGNATURE"); }
    let made_by_os = z[p + 5];
```

`le32` proves only that `p + 4 <= z.len()`. `z[p + 5]` is a plain index and panics when `p + 5 >= z.len()`; the release profile sets `panic = "abort"` (`Cargo.toml:92`). The loop advances `p` by `46 + nlen + elen + clen` (`:491`) using lengths from the entry itself and never checks `p` against `cd_off + cd_size`, so with a suitable entry count the walk can be steered past the directory, through the end record and into its trailing comment, which may end with the four signature bytes.

Effect: the daemon aborts on `Admit` of such an archive. Because the bytes must be TUF-signed first, this is a publisher-level denial of service only.

*Fix:* use `z.get(p + 5)`; stop when `p >= cd_off + cd_size`; require the walk to end exactly there. *Validate:* fuzz `check_mlpackage_zip` (it is a pure function of `&[u8]`); any panic is a failure.

#### F-53 — Deny-list format gate

`admit` chooses a sanitizer from the target name's suffix: `.safetensors`, `.mlpackage[.zip]`, otherwise `check_magic` (`admission.rs:77-84`). `check_magic` rejects a pickle `PROTO` opcode for protocols 2–5 at offset 0, Mach-O and ELF magic at offset 0, and a list of name suffixes (`sanitizer.rs:48-79`). Everything else is admitted. Not caught, for example: pickle protocols 0 and 1 (no `PROTO` header); a ZIP container holding `data.pkl` when the target is not named `.mlpackage`; scripts identified by a `#!` line; any executable format behind a few bytes of padding.

The safetensors path, by contrast, is a strict allow-list (see 15.2). The runner's manifest code recognises `safetensors`, `gguf` and `mlpackage` (`manifest.rs:344`); there is no GGUF sanitizer.

*Fix:* admit only named formats, each with a positive parser; refuse unknown suffixes.

#### F-54 — `RelayRollup`

The arm at `service.rs:577-610` has no peer check. Any UID admitted to the socket can submit a frame; the daemon encapsulates it to the ledger gateway and writes it to the outbox. In L3 the only test is `frame.len() == L3_FRAME`. The frame is not required to be a rollup, or signed.

Two consequences when a gateway key is configured:

- **Evidence suppression.** A peer other than the auditor can fill the outbox to `DEFAULT_MAX_OUTBOX_BYTES`; the auditor's next rollup then fails with `OUTBOX_DISK_FULL` (`:594-604`). Nothing drains the outbox (F-45), so the condition persists.
- **Unfiltered uplink.** The frame's content is opaque to UID 702 and bound for an external host. It is a path off the machine that the redaction gate does not sit on. Whether the gateway rejects non-rollup payloads was not checked (`services/ledger-gateway` is unread).

As shipped, neither applies, for a reason that is itself a finding: the gateway key comes from a command-line option `--ohttp-key-config` (`entry.rs:17`), a path to an unsigned file, and neither `launchd/com.enterprise.enclave.cas.plist` nor the plist renderer in `mcp-enclave/src/launchd.rs` passes it. `ohttp_gateway` is `None` and every `RelayRollup` returns `OHTTP_GATEWAY_UNCONFIGURED` (`service.rs:589`). Compliance rollups therefore cannot be queued at all in the installed configuration.

*Fix:* accept `RelayRollup` only from the auditor's UID; verify the frame's signature before queuing; take the gateway key from the signed host configuration; reserve outbox space per sender.

#### F-55 — Size checks after the read

- `Fetch`: `st.store.get(&uri.root)?` assembles and hashes the entire artifact, and only then is `b.len() > 512 * 1024` tested (`service.rs:530-531`). Any peer can make the daemon read a multi-gigabyte artifact into memory under the state lock by asking for it. The manifest's `len` is available without reading data.
- `FetchTarget`: `get_target_bytes` reads either a loose file at `store_dir.join(target_name)` or a single file under `chunks/` and returns it over IPC with no size cap (`config.rs:21-33`). The name must be a signed target, and the bytes are verified against TUF afterwards (`:44`), so this is not a read primitive; it is unbounded work.
- `config.rs:27`: `&blake3_hash[..2]` panics if the signed hash string is shorter than two bytes.
- The `chunks/<2 hex>/<hash>` layout assumed here should be compared with `ContentStore::chunk_path`; I did not read that helper.

#### F-56 — Stubs

- `CasRequest::Wipe` checks the caller, returns `Wiped` and journals `FETCH_KEYS_WIPED` (`service.rs:612-619`). It clears nothing. If the daemon holds no fetch keys that is harmless, but the audit record asserts an action that did not occur.
- `probe_host_conditions` reads AC-power state and hard-codes `unmetered: true`, `hotspot: false`, `thermal: Nominal`, `low_power: false` (`seedgate.rs:63-76`). The metering, thermal and low-power branches of the seed gate cannot be reached from real host state.
- The sanitizer admits dtype `I4` (`sanitizer.rs:42`); the runner's parser has no such type (`enclave-model-runnerd/src/safetensors.rs:34-41`) and will reject the file after admission. Conversely the runner accepts `F64`, `I64` and others the sanitizer bans. Not a bypass — the sanitizer is the stricter of the two on everything except `I4` — but the two lists should be one.

### 15.2 Checked and held

- **Safetensors admission** (`sanitizer.rs:151-270`). Header length is bounded and inside the file; nesting depth is limited before parsing; duplicate top-level keys are rejected; each entry may contain only `dtype`, `shape`, `data_offsets`; dtype is allow-listed; shape product and byte size use checked arithmetic; offsets are ordered and inside the data region; byte size must equal the offset span; after sorting, tensors must tile the data region exactly with no gap, overlap or trailing bytes. I found nothing to report in this function.
- **Order of checks in `admit`.** Signed-metadata verification, revocation flag, sanitizer, then store (`admission.rs:67-86`). Unsigned bytes do not reach a parser.
- **Archive member names.** Absolute paths, backslashes, NULs and any `..` component are rejected (`sanitizer.rs:317-330`).
- **ZIP64, compressed members and size mismatch** are rejected; total size is bounded by the signed length (`sanitizer.rs:409,441-469`).
- **`get_target_bytes`** verifies whatever it read against the signed target before returning it (`config.rs:44`).
- **Chunking.** `cut_point` indexes only within the slice it is given and the gear table is fixed and digest-pinned (`fastcdc.rs:33-95`).
- **Seed-gate state machine.** L3 is absorbing in zero-seed; seeding requires AC power, an unmetered link, nominal thermal state and no low-power mode (`seedgate.rs:125-162`). The inputs are the weak point (F-56), not the transitions.
- **`SeedDecision`, `FetchHostConfig`** apply the offline gate and signed-target lookup before answering (`service.rs:542-565`).

---

## 16. Addendum — seventh pass: swarm crate completed, and a profile-selection finding (2026-11-09, evening)

**Tree:** as sections 11–15. Static only, plus one read-only `grep` over the rendered plists in the owner's existing `.enclave-local/dist/launchd/` (not modified).

**Read:** `transport/constant_time.rs` (all), `transport/receipt.rs` (all), `transport/quota.rs` (all), `transport/qos.rs:15-160`, `snapshot.rs:19-158`, `service.rs:199-300` (start-up and `persist`), `lib.rs` module list. To follow one lead out of the crate: `enclave-core/src/runtime.rs:42-88` (profile option), the `profile` uses in each daemon's `entry.rs`, and `mcp-enclave/src/launchd.rs` (search only).

**Swarm crate:** every source file has now been read in whole or in large part. Not read: `tests/`, `main.rs`, the tail of `qos.rs` (after line 160), `governance.rs:280-end`.

### 16.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-57 | Installed daemons are never told their profile; all but one run as L1 | **High** | Likely | Config/Deploy | `enclave-core/src/runtime.rs:64,88`; rendered `launchd/*.plist`; each `entry.rs` |
| F-58 | Swarm start-up runs its L3 check before the signed profile floor is applied, and ignores a failed floor lookup | Medium | Likely | Implementation | `enclave-swarm-syncd/src/service.rs:239-241,268-278` |
| F-59 | Poison receipts are self-certifying, unverifiable by third parties, and discarded | Medium (latent) | Likely | Design | `transport/receipt.rs:56-119`; `transport/iroh.rs:196-219` |
| F-60 | TUF root pin is a file owned by the daemon it constrains; missing sealed state re-bootstraps silently | Low–Medium | Likely | Config/Deploy | `packaging/macos/install.sh:103`; `service.rs:200-226` |
| F-61 | Socket traffic-class constants differ across three files | Low | Possible | Implementation | `transport/qos.rs:15,21`; `transport/ohttp_fetch.rs:133,139`; `outbox.rs:26-27` |
| F-62 | Snapshot "probe" creates and deletes a real volume snapshot on every call | Low (latent) | Likely | Implementation | `snapshot.rs:55-100,117-118` |
| F-63 | Peer-facing limits rest on unauthenticated identifiers and in-memory counters | Low (latent) | Likely | Design | `transport/quota.rs:69-73,109-121`; `transport/constant_time.rs:43-48`; `transport/iroh.rs:141-143,178-186` |

#### F-57 — Installed daemons run as L1

**Evidence chain.**

1. `DaemonArgs` defaults `profile` to `Profile::L1` and changes it only for a `--profile` argument (`crates/enclave-core/src/runtime.rs:64,88`). I found no other input: no environment variable, no file.
2. Each daemon takes its operating profile from that field and nowhere else:
   - custody: `entry.rs:23` (`profile: args.profile`), and `:218` (`if args.profile == Profile::L3` gates construction of the egress gate);
   - agent runtime: `entry.rs:244`;
   - ZK auditor: `entry.rs:198` (`ZkConfig::new(args.profile, …)`), `:235`;
   - model runner: `entry.rs:108`.
3. A search of those four crates for `profile_floor` or `FetchHostConfig` finds nothing. Only the swarm daemon reads the signed host configuration (`service.rs:268-278`, `454-465`).
4. No property list passes `--profile`. This holds for the nine committed files in `launchd/` and for the nine files the renderer produced in `.enclave-local/dist/launchd/` on this machine (`grep -c -- '--profile'` returns 0 for each). In `crates/mcp-enclave/src/launchd.rs` the layout carries a `profile` field (`:30,46,158`) but the string `--profile` does not occur in the file. The only place that passes it is the developer mesh (`ctl.rs:129`, alongside `--dev-same-uid` and `--simulated-hardware`).

**Consequence.** After `make deploy-L2` or `deploy-L3`, custody, the agent runtime, the auditor and the model runner are L1 processes. The swarm daemon alone raises itself to the signed floor. Things that follow directly from code already cited in this report:

- Custody refuses YubiKey enrolment (`ENROLL_NOT_APPLICABLE_L1`, custody `service.rs:1087`), requires the L1 factor set for A3/A4, and never constructs the UID 705 egress gate (`entry.rs:218`).
- The auditor's quarantine threshold is the L1/L2 value, not the L3 single strike (`quarantine.rs:232`).
- An intent whose `profile` field says L2 or L3 is rejected by custody with `PROFILE_MISMATCH` (`ceremony.rs:244`), while the agent runtime builds drafts with its own (L1) profile, so the two agree with each other and disagree with the deployment.
- The swarm daemon may hold artifacts whose floor is L2/L3 and hand descriptors to a model runner that believes it is L1.

This also reframes earlier findings. Several were rated on how L3 behaves; on an installed host today the L3 code paths are not selected at all.

**Self-critique.** I have not run an install. If some step I did not read rewrites the plists, or a wrapper supplies the argument, this is wrong. The ledger says several L3 items were "verified on bare metal"; I cannot tell from here how those runs set the profile (the developer mesh does pass it).

**How to validate.** On an installed host: `launchctl print system/com.enterprise.enclave.custody | grep -A12 arguments`, and `mcp-enclave status` (each daemon's `state` string begins with or contains `profile=`; the swarm handler prints it at `service.rs:395-407`). Expect `L1` everywhere except possibly the swarm daemon.

**Fix.** Make the signed host configuration the single source: every daemon fetches the floor from UID 702 at start and refuses to serve until it has it; fail closed if it cannot. Do not rely on a launchd argument for a security level.

#### F-58 — Swarm start-up ordering

```rust
// crates/enclave-swarm-syncd/src/service.rs:239-241
if cfg.profile == Profile::L3 {
    crate::transport::ohttp_fetch::assert_l3_zero_listeners()?;
}
// ... :268-278  (after the service object exists)
if let Ok(bytes) = crate::config::get_host_config(g.store.root(), tuf_client, now) {
    if let Ok(cfg) = EnclaveHostConfig::from_json_bytes(&bytes) {
        g.profile = g.profile.max(cfg.profile_floor);
```

`cfg.profile` here is the command-line value, which F-57 shows is L1. The zero-listener assertion therefore never runs in an installed system, even when the signed floor then raises the daemon to L3 thirty lines later. And both `if let Ok` steps discard errors: a host whose signed configuration file is missing or unparsable stays at the command-line profile with no event recorded (the same pattern recurs on refresh, `:459-465`, noted in F-30).

*Fix:* resolve the effective profile first; treat an unreadable host configuration as fatal once a TUF root is pinned; then run profile-dependent checks. *Validate:* unit test with `start_with_wall_clock`, a store whose host config sets floor L3 and `cfg.profile = L1`; assert the listener check ran (inject it) and that a corrupted host config makes start-up fail.

#### F-59 — Poison receipts

- `PoisonReceipt::verify` checks the signature against `detector_id`, a public key carried in the receipt (`receipt.rs:95-117`). Any key pair produces a receipt that verifies. Nothing ties the detector to fleet membership.
- The claims contain a hash of the bad slice and a `session_binding` string supplied by the detector (`:56-66`). They contain nothing signed by the accused peer. A third party cannot distinguish a true report from a fabricated one.
- If receipts are ever used to exclude peers fleet-wide, any participant can exclude any other.
- In the only place a receipt is created, it is dropped: `verify_slice_or_quarantine` puts its signature into an error string and returns (`iroh.rs:209-218`). The receipt is not journalled, stored or sent, and the peer is removed from the in-memory allow-list only; `QuarantineTable` (`receipt.rs:124-157`) is not consulted or updated there.
- The field named `timestamp_utc_ms` is filled from `boot_clock_ns() / 1_000_000` (`iroh.rs:207`), a boot-relative counter.
- The signed bytes are bare JSON with no domain-separation prefix, under the node's identity key (`receipt.rs:56-69,88-89`).

*Fix:* have serving peers sign each slice response (root, index, slice hash, session transcript hash) and embed that signature in the receipt; verify the detector against the peer allow-list; prefix the signed message with a fixed context string; journal the receipt.

#### F-60 — TUF root pin ownership

`install.sh:103` installs `/var/db/enclave/cas/tuf/root.json` owned by `_enclavecas`, mode 0644, and the daemon is started with `--tuf-root` pointing at it. On start, sealed TUF state that is absent yields `Loaded::Fresh` and a bootstrap from that file (`service.rs:209,225`); state that is present is checked against it (`:220-223`).

So the anchor that limits what UID 702 may admit is writable by UID 702, and removing the sealed state makes the daemon adopt whatever the file then says, with `refreshed_at` reset to `None` (which also disables the offline gate, F-25). A compromised 702 already controls its store, so this adds little against that adversary. It matters for anything that can write files as 702 without being 702 — F-13 is such a primitive — and there the simplest effect is denial of service: a changed pin with intact sealed state makes every start fail with `TUF_ROOT_PIN_CHANGED`.

*Fix:* install the pin `root:wheel 0444` outside the daemon's writable tree; treat "pin present, sealed state absent" on a previously provisioned host as an error requiring operator action.

#### F-61 — Traffic-class constants

| File | `SO_TRAFFIC_CLASS` | `SO_TC_BK_SYS` |
|:---|:---|:---|
| `transport/qos.rs:15,21` | `0x108` | `0x100` |
| `transport/ohttp_fetch.rs:133,139` | `0x1080` | `100` |
| `outbox.rs:26-27` | `0x1080` | `100` |

At most one row can be right, and from memory of the Darwin header neither option value is (I recall `0x1086` for the option and decimal `100` for the class; `0x1080` is, I believe, a linger option). The call sites ignore or discard the `setsockopt` result (`ohttp_fetch.rs:311-321`, `outbox.rs:289`). If the values are wrong, background-class marking is silently not applied. *Validate:* `grep -n 'SO_TRAFFIC_CLASS\|SO_TC_BK_SYS\|0x1080' "$(xcrun --show-sdk-path)/usr/include/sys/socket.h"`.

#### F-62 — Snapshot probe

`probe_fs_snapshot_capability` calls `fs_snapshot_create` with a fixed name and then `fs_snapshot_delete`, ignoring the delete's result (`snapshot.rs:79,97-99`). `create_sealed_snapshot` runs the probe before every real snapshot (`:118`). APFS snapshots are per volume, not per directory, so each call snapshots the whole volume that contains the store. A failed delete leaves a snapshot pinning disk blocks, and the next probe then fails on the name collision with a generic `SNAPSHOT_PROBE_FAILED`. The module has no caller.

#### F-63 — Limits keyed on unauthenticated input

- `PeerRateLimiter` keeps one bucket per `peer_id` string in a map that never shrinks (`quota.rs:69-73`). With identity taken from the request (F-39), a caller gets a fresh bucket per invented id and grows the map without bound.
- `StagingQuotaManager` is a counter in memory (`quota.rs:109-121`); it restarts at zero with the process and is not reconciled with the disk. `*cur + chunk_size` is an unchecked addition under `overflow-checks = true`.
- `pad_to_budget` sleeps the handling thread up to the budget on every refusal, including requests with no valid token (`constant_time.rs:43-48`, `iroh.rs:141-143`). Refused requests therefore cost the server a fixed amount of wall-clock thread time each.
- A peer that always answers "unavailable" is not penalised (`iroh.rs:178-186`), so withholding is free.
- `LedbatController` only ever lowers `base_delay` (`qos.rs:129-131`). After a route change to a slower path every sample looks like queueing and the controller clamps to zero for 60 s at a time.

### 16.2 Checked and held

- **Root-pin change detection.** With sealed state present, a configured root that is not in the persisted chain stops start-up (`service.rs:220-223`).
- **Clock.** The trusted clock resumes from the persisted high-water mark, so a wall clock set backwards does not rewind TUF expiry checks (`service.rs:227-228`).
- **Start-up revocation sweep.** Revocations in the persisted metadata are applied before the service is returned (`service.rs:280-282`).
- **Unavailable frames** are fixed-size and derived deterministically from the request; the magic comparison is constant-time (`constant_time.rs:15-40`).
- **Receipt signing mechanics.** Key and signature lengths are checked before conversion; the claims are serialised identically for signing and verifying (`receipt.rs:95-117`).
- **Token bucket** arithmetic is in `f64` with a capacity clamp (`quota.rs:35-47`).
- **`clonefile`** rejects interior NULs and reports errno; it does not overwrite an existing destination (`snapshot.rs:19-40`).

### 16.3 Addition to the unwired-subsystem table (section 14.3)

| Subsystem | Where | Section |
|:---|:---|:---|
| Profile selection for installed daemons (`--profile` never passed; four of five daemons ignore the signed floor) | `runtime.rs`, each `entry.rs`, `launchd.rs` | 16 (F-57) |
| L3 zero-listener assertion (guarded by the command-line profile) | `service.rs:239-241` | 16 (F-58) |
| Peer quarantine table and poison-receipt persistence | `transport/receipt.rs` | 16 (F-59) |
| APFS snapshot and clonefile helpers | `snapshot.rs` | 16 (F-62) |
| Rate limiter, staging quota, LEDBAT controller, QoS setters | `transport/quota.rs`, `transport/qos.rs` | 16 (F-63) |

---

## 17. Addendum — eighth pass: agent runtime remainder (2026-11-09, night)

**Tree:** `HEAD` `bcd8d70`, clean working tree (the owner's remediations for sections 11–16 are committed). Line numbers below are for this commit. **I did not re-verify any earlier finding against it**; sections 1–16 describe the trees named in their own headers. Static only.

**Read:** `enclave-agent-runtime/src/heap.rs:60-290`; `plan/interpreter.rs` (all non-test code); `cedar_engine.rs:130-166,310-366` plus a keyword scan of the rest; `service.rs` arms `SubmitTurn` (≈795–845) and `RefreshPolicy` (975–1025); call-site searches for the plan interpreter, `ContextDag` and `progressive`. **Not read:** `heap.rs:290-end`, `context_dag.rs`, `progressive.rs`, `turn.rs`, `tools.rs`, `plan/frozen.rs`, `plan/ref_value.rs`, `a2a/`, `registry.rs` beyond `resolve`, most of `cedar_engine.rs` (entity construction, `fetch_cedar_bundle`), all tests.

### 17.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-64 | A policy bundle supplied inline to `RefreshPolicy` is loaded without a signature check | High | Likely | Implementation | `enclave-agent-runtime/src/service.rs:975-1010` |
| F-65 | The plan interpreter calls no tools, and its one builtin lets a plan assign its own labels | Medium (latent) | Likely | Design / Doc-drift | `plan/interpreter.rs:79-180` |
| F-66 | Literal tool arguments carry no label; the decision's input label covers only the handles the caller lists | Medium | Possible | Design | `pdp.rs:242-244`, `service.rs` `resolve` (≈472–487) |
| F-67 | Root token is unrestricted when the caller sends an empty tool list | Low | Likely | Implementation | `service.rs:818-822` |
| F-68 | Small items in the heap and interpreter | Low | Likely | Implementation | see text |

#### F-64 — Inline policy bundle is unsigned

```rust
// crates/enclave-agent-runtime/src/service.rs:975-981
IfcRequest::RefreshPolicy { bundle_json } => {
    if !is_admin(peer) { fail!(EPERM, "POLICY_REFRESH_ADMIN_ONLY"); }
    let bundle = match bundle_json {
        Some(b) => CedarBundle::from_json_bytes(&b),
        None => { ... crate::cedar_engine::fetch_cedar_bundle(dir, st.dev_same_uid) }
    };
```

Two sources of policy exist. With `None`, the bundle is fetched from UID 702 as a TUF target (`cedar_engine.rs:67-69`), so it is covered by threshold signatures, expiry and rollback checks. With `Some(bytes)`, the caller's bytes are parsed, validated against the schema for well-formedness (`CedarEngine::load`, `:134-141`) and installed with `swap_cedar`. No signature, version or origin is checked on that branch. `from_json_bytes` contains no verification step.

`is_admin` is "UID 0 or my own UID" (`service.rs:302`). So the party is root. That makes this a question about the threat model, and the answer the design gives elsewhere is that root alone should not be able to change policy: the Cedar rule `root-mutation-requires-signed-root-taint`, the L3 quorum factor for organisation-root mutations, and the description of the engine as loading "the signed `.cedar` + `.cedarschema` bundle" (`cedar_engine.rs:1`) all say policy is a quorum-controlled object. One IPC call from a root shell replaces it with any well-formed policy, including one that permits everything. The swap is journalled with the new bundle hash, so it is detectable after the fact.

*Fix:* remove the inline branch from release builds, or require the bytes to match a currently signed TUF target (name, length, both hashes) before loading. *Validate:* unit test that `RefreshPolicy { bundle_json: Some(permit-all) }` from a UID-0 peer is refused; on a VM, send it with the CLI and confirm `AuthorizeToolCall` for an A3 tool without step-up is still denied.

#### F-65 — Plan interpreter

`EnclaveStarlarkV1::execute` (`plan/interpreter.rs:79-164`) does three things: validates the source against the frozen dialect, runs a static Cedar pre-check for each tool the plan names, and evaluates the Starlark module for its string value. The global environment is `GlobalsBuilder::standard()` plus one builtin (`:168-179`):

```rust
fn make_ref(handle: &str, conf: &str, taint: &str) -> anyhow::Result<PlanRef> {
    Ok(PlanRef::new(handle, conf, taint))
}
```

- There is no builtin that invokes a tool. The context's `pdp`, `heap`, `tool_host` and `grant_signing_key` fields are never used. `output_refs` is always empty (`:162`). The interpreter does not execute plans in the sense the design describes; it type-checks and evaluates them.
- `make_ref` takes the confidentiality and taint labels as arguments from the plan. The plan is model-authored. If these references are ever consumed by a tool-calling builtin, the planner chooses the labels of its own inputs.
- `authorize_static` evaluates Cedar with fixed facts: input C1/T1, `hw_grant: false`, profile hard-coded to L2 (`cedar_engine.rs:345-363`). Any plan naming an A3 or A4 tool therefore fails the pre-check unconditionally, and the check says nothing about the data a plan will actually pass.
- `execute` has no caller outside its own file and tests. `ContextDag` and `progressive` likewise.

*Fix when wiring:* references must be created only by the runtime from heap envelopes (whose labels are MAC-protected, `heap.rs:205-212`); remove `make_ref` from the plan's namespace; route every tool call through `Pdp::authorize`.

#### F-66 — Literal arguments are unlabelled

`Pdp::authorize` derives the input label by joining the heap entries named in `req.arg_slots` (`pdp.rs:242-244`). `arg_slots` is built in `resolve` from the caller's `arg_handles` list. The argument document itself, `args_jcs`, is caller-supplied JSON that is checked for canonical form and hashed, and is not inspected for content. If a caller sends an empty handle list, the input label is `Label::BOTTOM` and the baseline rule `context.input_c <= resource.sink_clearance` passes for any sink.

Whether this matters depends on a property I have not established: that the party composing `args_jcs` never has labelled plaintext to put in it. The heap design (payloads stay in UID 704; the planner sees handles) aims at exactly that, and tool outputs are scrubbed before storage. But user-turn text and attachments are also inputs to the planner, and `ingest_attachment` labels them by default rather than by content (`heap.rs:172-202`). Hence `Possible`.

*What to check:* trace where handle placeholders in `args_jcs` are substituted with payload bytes, and confirm that a literal string in `args_jcs` can only originate from T1/T2 structural input. *Test:* submit a turn whose directive contains a marker string, have the caller place that marker literally in `args_jcs` for a C1 sink with no handles, and see whether the decision is `allow`.

#### F-67 — Empty tool list means unrestricted

`SubmitTurn` passes `allowed_tools = None` when `tools` is empty (`service.rs:818-822`). The new `mint_root_with_tools` then issues a root token with no tool caveat, which restores the behaviour reported as F-35 for any ingress that omits the list. An absent restriction should mean no tools, not all tools.

#### F-68 — Smaller items

- `CapabilityHeap::store` enforces a byte budget (`heap.rs:86-92`) and I saw no eviction in the lines read; a long session or a chatty tool reaches `CAPABILITY_HEAP_FULL` and stays there. Check `heap.rs:290-end` for release logic.
- Handles are sequential (`$v_0`, `$v_1`, …; `heap.rs:70-77`). Any caller can name any live handle; possession of a handle string is not a capability. Authorisation relies on the PDP joining labels, not on handle secrecy. This is fine if intended, and worth stating.
- `derive` hashes parent handles, not parent envelope MACs or payload hashes, into `provenance_dag_blake3` (`heap.rs:280-287`). Handles restart at zero each boot, so the same DAG hash recurs across boots for unrelated data.
- The interpreter prints evaluation errors with `eprintln!` (`plan/interpreter.rs:147`). Starlark error text can include fragments of the plan and of values; launchd sends stderr to a log file.
- Fuel exhaustion is recognised by searching the error text for "tick" or "limit" (`:148-151`); any other error mentioning "limit" is misreported as fuel.

### 17.2 Checked and held

- **Heap integrity.** Every `get` re-verifies the envelope MAC under a per-boot random key; a presented envelope must equal the stored one byte for byte (`heap.rs:205-226`). Unknown handles are refused as forgeries.
- **Label join.** `join` takes the least upper bound over all named inputs and caps entity fan-in (`heap.rs:229-251`); `admit_slots` applies the slot's Biba rule per argument and returns the highest taint in structural slots (`:255-265`).
- **Tool output labelling.** Tool outputs are always T3; unannotated tools are raised to at least C3; outputs without entity ids at C3 or above are charged to the global unstructured pool (`heap.rs:114-169`, `service.rs` `ingest_tool_output`).
- **Policy loading.** Bundles are validated in `ValidationMode::Strict` and any validation error is fatal (`cedar_engine.rs:134-143`); the token cache is cleared on swap (`pdp.rs:218`).
- **Turn ingress** is restricted to root or the daemon's own UID, and the QIF budget is range-checked (`service.rs` `SubmitTurn`).

### 17.3 Addition to the unwired-subsystem table

| Subsystem | Where | Section |
|:---|:---|:---|
| Plan interpreter (`EnclaveStarlarkV1::execute`) | `plan/interpreter.rs` | 17 (F-65) |
| Context DAG, progressive disclosure | `context_dag.rs`, `progressive.rs` | 17 |

---

## 18. Addendum — ninth pass: agent runtime completed (2026-11-09, night)

**Tree:** `bcd8d70`. Static only. Earlier findings not re-verified.

**Read:** `a2a/verifier.rs` (all), `a2a/spiffe.rs:20-120`, `plan/frozen.rs` (all), `turn.rs` (all non-test), `heap.rs:289-395`, `cedar_engine.rs:196-290`, `tools.rs` (function list and the `open_beneath` outline). **Not read in this crate:** `a2a/transport.rs`, `a2a/mod.rs`, `context_dag.rs`, `progressive.rs`, `plan/ref_value.rs`, `registry.rs` beyond `resolve`, `entry.rs`, `cedar_engine.rs:1-130,290-310,366-end`, tests.

### 18.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-69 | Frozen-plan validation is textual and can be sidestepped | Medium (latent) | Likely | Implementation | `plan/frozen.rs:28-104` |
| F-70 | Cedar entity cache has no bound and is keyed on caller-influenced strings | Low–Medium | Likely | Implementation | `cedar_engine.rs:212-262` |
| F-71 | Capability heap has no eviction | Low | Likely | Design | `heap.rs:86-92,361-365` |
| F-72 | Tool descriptions enter the planner context unlabelled | Low–Medium | Possible | Design | `turn.rs:38-52,57-85` |
| F-73 | SPIFFE verifier takes the first URI SAN; identifier syntax is loosely checked; a test CA ships in library code | Low | Likely | Implementation | `a2a/verifier.rs:20-28`, `a2a/spiffe.rs:20-45,100-120` |

#### F-69 — Textual plan validation

`validate_frozen_plan` enforces its rules by matching the start or contents of each trimmed source line, and finds tool calls by searching for the substring `tool_call(`. Each rule has a form the matcher does not see:

| Rule | How it is checked | Not matched |
|:---|:---|:---|
| No dynamic attribute access | line contains `getattr(` or `setattr(` (`:41`) | binding the function to another name first, or a space before the parenthesis |
| L3 loops must be `for … in range(N)`, N ≤ 16 | line starts with `for ` and the text after the first `range(` up to the first `)` parses as an integer (`:50-70`) | comprehensions (the line does not start with `for `); a tab after `for`; an expression that begins with `range(1)` and continues |
| No `load`/`import` | line starts with those words (`:32-36`) | covered separately by `enable_load = false` in the dialect, so this one holds |
| Tool calls are enumerated for the static Cedar pre-check | substring search for `tool_call(`, arguments split on commas up to the first `)` (`:84-101`) | a call through another name; a space before the parenthesis; arguments that are variables (the variable's *name* is recorded as the server or tool); occurrences inside strings and comments are counted as calls |

A plan can therefore contain unbounded iteration in L3 and tool invocations that the pre-check never sees or sees under the wrong name. Two mitigations exist: evaluation has a tick budget (though `let _ = eval.set_max_tick_count(...)` at `interpreter.rs:139` ignores a failure to set it), and no tool-calling builtin is registered at all (F-65), so nothing can be invoked today.

*Fix:* walk the parsed AST (already produced at `:77`) instead of the text: reject comprehension and loop forms by node type, resolve call targets by binding, and require tool and server arguments to be string literals.

*Validate:* unit tests for each row's third column against `validate_frozen_plan(…, Profile::L3)`; each must be rejected.

#### F-70 — Unbounded entity cache

`CedarEngine::build` caches computed entities under `(agent, depth, tool)` (`cedar_engine.rs:212-216,255-260`). `agent` is the principal string, which is `"chain:<8 bytes of token hash>"` or `"unverified"`; `tool` includes the resource name, which for a tool not in the lock is `mcp://{server}/{tool}` built from the request (`registry.rs:174`). I saw no size limit or eviction in the lines read. A peer admitted to the socket can submit `AuthorizeToolCall` with a fresh tool name each time and add an entry per call until the daemon reaches its memory ceiling.

*Fix:* bound the cache (LRU) or cache only tools present in the lock. *Validate:* loop 10⁶ authorisations with distinct tool names in a test and watch resident memory.

#### F-71 — Heap never shrinks

`store` refuses new values once `resident + len` exceeds the budget (`heap.rs:86-92`). The only code that removes values is `wipe`, which clears everything and rotates the MAC key (`:361-365`). There is no per-turn release. A session that ingests tool outputs steadily reaches `CAPABILITY_HEAP_FULL` and stays there until a wipe (sleep, lock or operator action). Any peer allowed to call `IngestToolOutput` can bring that about deliberately.

#### F-72 — Tool descriptions in the planner prompt

`PlanCompileContext::render` writes, for each tool, `tool {name}({params}) — {description}` next to the T1 directive (`turn.rs:43-49`). The `ToolSignature` values come from the `SubmitTurn` request (`compile_turn`'s `tools` parameter), not from the registry. Description text that originates from a tool server is the standard carrier for tool-poisoning instructions; here it reaches the planner with no taint marker, unlike attachments, which are rendered as opaque stubs.

`Possible` because I did not trace where the ingress obtains the signatures. If they are copied from the pinned lock file, the content is at least fixed at pin time; if they come from a live `tools/list`, a server can change them.

*Check:* find the constructor of `ToolSignature` in the ingress path and whether `tools_list_digest` pinning covers descriptions.

#### F-73 — SPIFFE handling

- `extract_spiffe_id` returns the first URI SAN it finds (`verifier.rs:20-28`). SPIFFE X.509-SVIDs must carry exactly one; a certificate with several should be rejected, not resolved by order.
- `SpiffeId::parse` requires the scheme, a non-empty trust domain and a leading slash, and nothing else (`spiffe.rs:20-45`): no check for upper case, port, user-info, query, fragment, empty or dot segments. Comparison is by exact string, so this errs towards rejection, but two spellings of one identity are two identities.
- `SpiffeTestCa`, which generates an unconstrained CA with `rcgen`, is compiled into the library under the `l2-a2a` feature, not under `cfg(test)` (`spiffe.rs:100-120`). Confirm no production path constructs it.
- No revocation checking of SVIDs; lifetime is the only bound.

### 18.2 Checked and held

- **mTLS verification.** Chains are validated to the configured roots with the `ring` provider; TLS 1.2 signatures are refused outright; the trust domain must match; an exact peer id can be pinned (`verifier.rs:67-107,123-146`).
- **Attachment binding.** Each attachment's handle and BLAKE3 must match the user turn before it is stored (`turn.rs:69-72`).
- **Derived and declassified values.** `derive` joins parent labels and refuses C3+ values with no entity set; declassified enums are stored at a fixed C2/T2 with their entity keys retained (`heap.rs:268-353`).
- **Heap wipe** clears values and rotates the per-boot MAC key (`heap.rs:361-365`).
- **Cedar entities and context** are built through the typed API from server-side values; there is no string interpolation into policy text (`cedar_engine.rs:197-290`).
- **`open_beneath`** opens path components one at a time relative to a directory descriptor and refuses symlinks (`tools.rs:59-102`); body not read line by line.
- **Dialect.** `load` is disabled at the parser level (`plan/frozen.rs:9-12`).

---

## 19. Addendum — tenth pass: crypto modules (2026-11-09, night)

**Tree:** `bcd8d70`. Static only. **Depth caveat:** these four files total about 3 260 lines. I read the hybrid KEM combiner, the composite signature sign/verify entry points and the DPoP time check line by line; the rest was a structured scan of function signatures, KDF inputs, labels, comparisons and failure paths. Treat "held" items below as "nothing seen in a scan", not as a cryptographic review.

**Read:** `pqc.rs:444-472,618-668` plus scan of 1–740; `dpop.rs:289-297` plus scan; `hpke_envelope.rs` scan of 1–400; `pop_biscuit.rs` scan of 430–760 (sections 12 and 14 covered 267–354 and the caveat templates). **Not read:** `pop_biscuit.rs:1-266,355-430,760-end`, `hpke_envelope.rs:400-end` (the A3/A4 sealer state machines), `epoch.rs`, `sas.rs`, `time.rs`, `canonical_json.rs`, `b64.rs`, `tuf.rs` outside the parts cited in sections 3 and 11.

### 19.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-74 | DPoP verifier subtracts an attacker-chosen `iat` without overflow protection | Medium (latent) | Likely | Implementation | `enclave-crypto/src/dpop.rs:295` |
| F-75 | DPoP replay cache can be filled by anyone when no key binding is required | Low (latent) | Likely | Design | `dpop.rs:238-246,298-316` |
| F-76 | Hybrid KEM is labelled X-Wing and uses its HPKE code point, but is a different construction | Low | Likely | Doc-drift / interop | `pqc.rs:9,441-472`; `ohttp.rs:38` |
| F-77 | PoP-Biscuit: holder facts are recovered by parsing block source text; caller supplies its own clock-skew allowance | Low | Possible | Implementation | `pop_biscuit.rs:521-560,710-713` |

#### F-74 — DPoP `iat` arithmetic

```rust
// crates/enclave-crypto/src/dpop.rs:291-296
let iat = claims.get("iat").and_then(Value::as_i64).ok_or_else(|| err!(EINVAL, "DPOP_NO_IAT"))?;
if (now - iat).abs() > self.max_skew_s {
```

`iat` is any signed 64-bit integer from the proof. The workspace release profile sets `overflow-checks = true` and `panic = "abort"` (`Cargo.toml:92,95`). `now - iat` overflows for a sufficiently negative `iat`, and `.abs()` overflows for the minimum value; either aborts the process. This line runs *after* signature verification, but a DPoP proof is signed by the key embedded in its own header, so producing a validly signed proof with any `iat` needs no secret.

`DpopVerifier` and `verify_egress_dpop` have no caller outside `dpop.rs` in `crates/` or `services/`, so today this is latent. Whichever service adopts the verifier inherits a one-request crash.

*Fix:* `now.checked_sub(iat).map(i64::unsigned_abs)` and treat `None` as out of window. *Validate:* unit test with `iat = i64::MIN` and `iat = i64::MAX`; both must return `DPOP_IAT_OUT_OF_WINDOW`. Grep the workspace for other `(a - b).abs()` on parsed integers.

#### F-75 — Replay cache saturation

`remember` fails closed with `DPOP_REPLAY_CACHE_SATURATED` when the `jti` cache is full (`dpop.rs:238-246`). The `jti` is recorded after the optional `cnf.jkt` comparison (`:298-316`). When the caller supplies no expected thumbprint, every self-signed proof with a fresh `jti` and a current `iat` is accepted and occupies a slot for the replay window. An unauthenticated sender can hold the cache full and so deny all legitimate proofs. Fail-closed is the right local choice; the gap is that admission to the cache is not gated on a bound key.

#### F-76 — "X-Wing" naming

`combine_shared_secrets` computes `HKDF-SHA256(salt = none, ikm = ss_MLKEM ‖ ss_X25519 ‖ ct_X25519 ‖ pk_X25519, info = "depot-v3-XWing-X25519-ML-KEM-768")` (`pqc.rs:446-472`). It binds the same four values X-Wing binds, in the same order, and rejects an all-zero X25519 output (`:333,420`). I see no weakness in that from a scan.

It is not X-Wing: X-Wing specifies SHA3-256 over those values and a fixed label, with its own key and ciphertext encodings. The module header cites "IETF CFRG X-Wing" (`:9`) and `ohttp.rs:38` puts `0x647A` — the code point assigned to X-Wing — on the wire as the KEM id. A peer that implements the real construction will not interoperate, and a reader of a packet capture or the spec will assume a standard that is not in use. Either implement X-Wing exactly or use a private-use identifier and describe the construction as bespoke.

#### F-77 — PoP-Biscuit parsing and skew

- `parse_pop_holders` extracts `pop_holder(i, pk, cb)` by string operations on a block's printed source (`pop_biscuit.rs:521-560`), and `parse_policy_bundle_blake3` does likewise (`:495-515`). Recovering structured facts from rendered Datalog depends on the printer's exact formatting and on no attacker-influenced string containing the same token sequence. I did not construct a counter-example; the check at `:611` (exactly one holder fact per block, with the block's own index) limits the room. A typed query through the Biscuit authorizer would remove the question.
- `skew = wire.clock.skew_ms.unwrap_or(0).min(MAX_SKEW_MS)` (`:711`): the presenter states how much skew to allow itself, up to the maximum, when the lifetime bound is checked. The bound should use a verifier-side constant.

### 19.2 Checked and held (scan level)

- **Composite signatures.** `sign` and `verify` build one message that carries a domain string, the classical key, a digest of the post-quantum key and the length-prefixed payload; both component signatures are over that message and both must verify (`pqc.rs:478-490,622-720`). ML-DSA is called with a fixed context string.
- **Hybrid KEM hygiene.** Intermediate secrets are zeroized on success and error paths; the shared-secret type redacts its `Debug` output and zeroizes on drop (`pqc.rs:164-170,198-201,329-349`).
- **Tier envelopes.** A3 and A4 use distinct info strings and PRF labels; the wrapped tier key's associated data includes tier, epoch and public key; each seal uses a fresh encapsulation, so the derived key and nonce are single-use (`hpke_envelope.rs:85-91,191-212,258-262,312-347`). `open` checks tier and epoch before decapsulating.
- **DPoP structure.** Three-part JWS; `typ` and `alg` pinned; private JWK members rejected; only P-256 accepted; method and normalised URI compared; optional access-token hash checked (`dpop.rs:259-312`).
- **PoP verification order.** Transport allowed for profile, argument digest equality, hop count, channel binding, then strict Ed25519 verification of the detached proof under the tip key (`pop_biscuit.rs:653-700`). Authorizer limits are set (500 facts, 100 iterations, 25 ms).

---

## 20. Addendum — eleventh pass: ZK AIRs and rollup (2026-11-09, night)

**Tree:** `bcd8d70`. Static only; no proof was generated or verified.

**Read:** `zk/sig_air.rs:47-66`, `zk/merkle_air.rs:48-78`, `zk/poseidon2_air.rs:52-102` (the complete `eval` of each); constraint lines of `zk/imt_air.rs:59-95` and `zk/air.rs:105-175`; `zk/engine.rs` (which AIR is proved, transcript seeding, lines 148–180 and 347–427); `rollup.rs:116-266` (frame build and validation, scan); `docs/reviews/ZK_UNDERCONSTRAINT_AUDIT_2026-11-06.md:1-80`. **Not read:** `zk/lookup.rs` beyond signatures, `zk/field.rs`, `zk/manifest.rs`, `relation.rs`, `witness.rs`, `cohort.rs`, `tombstone.rs`, `thermal.rs`, `rollup.rs:266-end`, `tools/zk-audit/audit_chips.py`, trace generation in `engine.rs:186-346`.

### 20.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-78 | The proved statement is an accumulator only; most public inputs are unconstrained | High | Likely | Proof / Design | `zk/air.rs:105-175`, `zk/engine.rs:347-427` |
| F-79 | Hash, Merkle and MAC chips do not constrain their outputs, and are not part of any proof | High (assurance) | Likely | Proof | `zk/poseidon2_air.rs:52-102`, `zk/merkle_air.rs:57-78`, `zk/sig_air.rs:47-66` |
| F-80 | The under-constraint audit's conclusion is not supported by its probes | Medium | Likely | Doc-drift | `docs/reviews/ZK_UNDERCONSTRAINT_AUDIT_2026-11-06.md:7-22,27-66` |
| F-81 | Rollup frame: cohort size is self-declared; L2 anchor signatures checked for presence in the lines read; size constant and messages disagree | Low–Medium | Possible | Implementation | `rollup.rs:20,243-263` |

#### F-78 — What the STARK proves

`prove_epoch`, `prove_epoch_hiding`, `verify_epoch` and `verify_epoch_hiding` all instantiate one AIR, `EpochAir` (`engine.rs:360,385,407,427`). No other chip is referenced in `engine.rs`.

`EpochAir::eval` (`air.rs:105-175`) enforces, per row: `active`, `is_fold`, `is_tomb` are bits; exactly one of fold/tomb on active rows; `delta` is zero on tombstone and inactive rows; `delta` and `slack` each equal a 14-bit decomposition; `slack = cap − used`. Across rows: active rows form a prefix; `seq` counts up from zero; `used` accumulates `delta`. At the boundaries: `used` starts at `used_in + delta`, ends at `used_out`, and the last active `seq` equals `span`, where `span = s_end_low − s_start_low`.

Of the 57 public values (`air.rs:54-89`), the constraints reference six: `SPAN`, `CAP`, `USED_IN`, `USED_OUT`, `S_START_LOW`, `S_END_LOW`. The other 51 — `J_IN` and `J_OUT` (journal roots), `NULLIFIER_E`, `R_FLEET_PK`, `QIF_ROOT_PREV`, `QIF_ROOT_CURR`, `S_START_HIGH`, `S_END_HIGH`, `COHORT_SIZE` — appear in no constraint. They are absorbed into the Fiat–Shamir transcript (`engine.rs:148-180`), so a finished proof cannot be re-attached to different values, but the proof asserts nothing about them.

**The statement actually proved** is: there exist `span + 1` values, each below 2¹⁴, summing to `used_out − used_in`, with the running total never above `cap`. A prover can satisfy that for any `used_in ≤ used_out ≤ cap` it chooses, with any journal roots, nullifier, fleet key and QIF roots it chooses.

**What is therefore not proved,** though the public-input names suggest it: that the deltas are the charges recorded in the journal between `J_IN` and `J_OUT`; that the journal is the host's real one; that the host is a member of the fleet committed to by `R_FLEET_PK`; that the nullifier is correctly derived; that the QIF root transition is valid; that sequence numbers above 16 bits are consistent (only the low limbs enter `span`).

A host that has exceeded its budget, or whose auditor process is compromised, can produce a valid proof of compliance. Whatever binds the witness to reality happens outside the proof (`relation.rs`, `witness.rs`, the 704 co-signature — unread), which means it is checked by the prover's own machine and not by the verifier.

*Fix (substantial):* either describe the artefact honestly as a signed attestation with a range proof on one counter, or build the relation: in-circuit Poseidon2 with full round constraints, Merkle paths from each charged leaf to `J_OUT`, a fleet-membership path to `R_FLEET_PK`, nullifier derivation, and lookup arguments tying the chips together.

*Validate:* write a test that builds an `EpochStatement` with random `j_in`, `j_out`, `nullifier_e`, `r_fleet_pk` and QIF roots and an arbitrary delta sequence; `prove_epoch` followed by `verify_epoch` should fail if the proof meant what its inputs imply. I expect it to pass.

#### F-79 — The auxiliary chips

Complete constraint sets, from each `eval`:

- **`SigAir`** (`sig_air.rs:47-66`): `active` is a bit; and, for each key limb `k`, `active · ((1 − active) · k) = 0`. Given the first constraint, the second is identically zero. The message digest, public-key leaf and tag columns are bound to underscore-prefixed locals and never used (`:59-61`). The chip constrains nothing about a MAC or signature.
- **`MerkleAir`** (`merkle_air.rs:48-78`): `active` and `dir` are bits; the next row's `curr` equals this row's `parent`. The left/right selection is computed into `_left` and `_right` and discarded (`:60-61`). Nothing relates `parent` to a hash of `curr` and `sibling`.
- **`Poseidon2Air`** (`poseidon2_air.rs:52-102`): `active` is a bit; `x2 = x²` and `x4 = x2²` per state element; next row's input equals this row's output; `step` is zero on inactive rows. The absorbed-rate sum is computed into `_s_abs` and discarded (`:79`). There are no round constants, no linear layer, and no constraint from the S-box powers to `STATE_OUT`. The output is free.
- **`LassoDfaAir`**: see F-07.
- **`ImtAir`** (`imt_air.rs:59-95`): bits and two range differences (`target − low − 1`, `high − target − 1`) are constrained; I did not confirm whether the roots are tied to anything.

None of these chips is instantiated by the engine (F-78), so their weakness does not currently forge anything; equally, their existence contributes nothing to what is proved. The helper in `lookup.rs` for a log-derivative argument is not called from the `eval` functions above.

#### F-80 — The prior audit

`ZK_UNDERCONSTRAINT_AUDIT_2026-11-06.md` reports "APPROVED / NO UNDER-CONSTRAINTS FOUND (9/9 probes UNSAT)" and concludes, among other things, that "membership and non-membership constraints strictly bind values to committed roots" and, for the MAC chip, that "key registration and tag generation are strictly bound" (lines 7–22, 65–66).

The probes it lists are narrower than those conclusions: for Poseidon2, that `x²` and `x⁴` are uniquely determined by `x`; for Merkle, that the direction bit is boolean and the selection is determined; for the DFA, that entering the reject state sets a flag. Each is true of the code. None asks whether the chip's *output* is determined by its *input*, which is the property "no under-constraint" names. The code in F-79 shows it is not. The document's status line should not be relied on, and `tools/zk-audit/audit_chips.py` should be read to see whether it models the Rust constraints or a hand-written idealisation of them.

#### F-81 — Rollup frame

- `cohort_size` is a field of the frame and a public input with no constraint (F-78). `validate_frame` requires it to be at least 32 in L3 (`rollup.rs:246`). The anonymity-set size is whatever the sender writes.
- For L2, the lines read require `hardware_batch_anchor_sigs` to be present (`:259-263`). I did not find their verification in `rollup.rs:116-266`; it may be in the unread remainder or in the gateway.
- `L3_FRAME_BYTES` is 327 680 (`:20`, "320 KiB" in the header comment), while the padding comment says "exactly 128 KiB" (`:167`) and the error code is `L3_FRAME_NOT_128KIB` (`:244`). The schema's invalid example is named for a 4 KiB frame. One number should be normative.

### 20.2 Checked and held

- **Transcript.** A domain string, the statement's digests and every scalar public input are absorbed before any commitment (`engine.rs:148-180`), matching the "all public inputs before any commitment" requirement in the review brief.
- **FRI parameters** in code are 84 queries, blow-up 4, 16-bit grinding (`engine.rs:59-63`), and `validate_frame` rejects a frame declaring anything else (`rollup.rs:220-229`). The soundness level those give is the open question in section 9, item 1.
- **Accumulator arithmetic.** Within `EpochAir`, the range decompositions do bound `delta` and `slack` to 14 bits, so `used ≤ cap` holds for the proved sequence, and the active-prefix and sequence-increment constraints are present (`air.rs:124-175`).
- **Frame hygiene.** Proof length is bounded and must match the declared length; the declared padded size must equal the wire size; L3 frames must not carry hardware signatures (`rollup.rs:124-131,232-252`).

---

## 21. Addendum — twelfth pass: custody `handle_state`, `vault.rs`, `ctap/` (2026-11-09, night)

**Tree:** `bcd8d70`. Static only. Earlier findings not re-verified, except where a re-read of the same lines showed a change (noted).

**Read:** custody `service.rs` `handle_state` (all arms: `Status`, `Tokenize`, `ScrubText`, `Tamper`, `CoSignTombstone`, `AllocateSlot`, `BootEpoch`, `FetchWitness`); `vault.rs:150-360` (construction, surrogate minting and verification, `tokenize` through the C3 branch) plus `:419-459` from section 12; `ctap/hid.rs` (packetiser, reassembler bounds); `ctap/macos_hid.rs:84-135,165-200,255-325`; `ctap/client.rs:270-345` (`enroll`); `ctap/mds.rs` `check` (conditions only); `ctap/x509.rs:268-290` and its function list. **Not read:** `vault.rs:360-418,459-end` (`scrub_text`, bulk path, wipe), `ctap/{cbor,pin,transport,virtual_device,emulator,mod}.rs`, most of `ctap/x509.rs` and `ctap/client.rs`, `lease.rs`, `factors.rs`, `oidc.rs`, `zeroizer.rs`, `lifecycle.rs`, `ingress.rs`, `sep.rs`, `darwin_sep.rs` beyond `open`.

**Change observed.** `Tamper` now checks the caller before revoking leases (the order reported in F-28 is corrected in this tree).

### 21.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-82 | Synthetic SSN surrogates are drawn from 10⁸ values and a collision overwrites the earlier entry | Medium | Likely | Implementation | `enclave-custody-vaultd/src/vault.rs:236-246,339-347` |
| F-83 | No PIN path exists, so the `YubikeyPinUv` factor depends on built-in user verification | Medium | Possible | Design | `ctap/client.rs` (no PIN-token request), `ceremony.rs:393-407` |
| F-84 | HID layer opens the first FIDO-usage device it finds | Low | Likely | Implementation | `ctap/macos_hid.rs:165-200` |
| F-85 | Hand-written X.509 path code with no validity or CA-constraint checks found | Low | Possible | Implementation | `ctap/x509.rs` |
| F-86 | Vault map and surrogate tag: unbounded growth; 24-bit tag | Low | Likely | Implementation | `vault.rs:164,232-234,262-270` |

#### F-82 — Surrogate collisions

```rust
// crates/enclave-custody-vaultd/src/vault.rs:236-246
let r = enclave_core::rng::u64();
let core = format!("SYNTH-SSN-9{:02}-{:02}-{:04}", r % 100, (r >> 8) % 100, (r >> 16) % 10_000);
format!("{core}-{}", self.tag(&core))
```

The surrogate for a tokenised SSN is determined by three random fields with 100 × 100 × 10 000 = 10⁸ combinations; the tag is a MAC of those same digits and adds no entropy. `tokenize` stores the sealed value with `self.store.insert(s.clone(), …)` (`:339-347`), which replaces any existing entry under that key without checking.

By the birthday bound, the chance that two SSNs tokenised in one custody session receive the same surrogate is about n²/(2·10⁸): roughly 0.5 % at 1 000 values, 40 % at 10 000. When it happens, the earlier surrogate — already handed out, possibly stored in a document or tool result — now resolves to the later person's SSN. The associated data is the session id plus the surrogate string, so decryption succeeds. A later approved detokenisation of the first surrogate discloses the wrong record.

The C3 and PHI surrogates use 16 and 8 random bytes respectively (`:248-258,331-334`) and do not have this problem.

*Fix:* use at least 96 random bits in every surrogate (format-preserving display can be derived separately), and make `insert` refuse an occupied key. *Validate:* unit test that tokenises 20 000 distinct SSNs with a grant and asserts 20 000 distinct surrogates and `stored_len() == 20 000`.

Related: the surrogate itself contains a `9dd-dd-dddd` digit group. The auditor's redaction automaton (F-07) matches any 3-2-4 digit pattern, so in L3 text that carries SSN surrogates would be refused at the egress gate as unredacted C4. Whether `enclave_core::pii::scan` excludes the 9xx range was not checked.

#### F-83 — User verification without a PIN

`enroll` requires the authenticator to support `hmac-secret` and PIN/UV protocol 2 (`client.rs:279`), and the client imports the key-agreement helpers (`:16`). A search of `client.rs`, `pin.rs`, `entry.rs` and `service.rs` finds no code that obtains a PIN from anyone or requests a PIN/UV auth token. The ceremony asks for an assertion with `require_uv` when the factor set includes `YubikeyPinUv` (`ceremony.rs:393-397`).

On an authenticator without a built-in verifier (a standard YubiKey 5), user verification is only possible with a PIN token. If that is the deployed hardware, either the assertion comes back without the UV flag and every such ceremony fails, or UV is in practice not enforced. On biometric keys it would work. This needs a hardware run to settle: perform an L3 A4 ceremony with the intended key model and record the `uv` flag in the returned authenticator data.

#### F-84 — First matching HID device

`MacHidDevice::open_first` matches on the FIDO usage page and usage and takes the first device (`macos_hid.rs:165-200`); no vendor, product or serial is pinned at this layer. Assertions are verified against the enrolled credential and AAGUID, and L3 rejects devices behind a hub (`ceremony.rs:368-374`), so a foreign device cannot produce an approval. It can cause every ceremony to fail while it is enumerated first, and it receives the CTAP traffic intended for the real key, including the key-agreement exchange.

*Fix:* enumerate all matches and select the one whose `getInfo` AAGUID equals the enrolled credential's.

#### F-85 — X.509 code

`ctap/x509.rs` (about 23 KB) is a bespoke DER and certificate implementation used to check packed attestation at enrolment (`client.rs:321-330`). Its public surface is `verify_signature` and `verify_packed_attestation` (`:295,323`). A keyword search of the file finds no handling of `notBefore`/`notAfter`, basic constraints or path length. For FIDO batch attestation, ignoring validity is common practice; not checking that intermediates are CAs is less so. As a hand-written parser of device-supplied bytes it is also the first file in this crate I would fuzz. I did not read it line by line.

#### F-86 — Smaller items

- `store` is a `HashMap` with no cap (`vault.rs:164`); UID 704 can add entries until custody reaches its memory ceiling.
- The surrogate tag is three MAC bytes (`:232-234`). It authenticates format only — an unknown surrogate fails the map lookup regardless — so this is a note, not a weakness.
- All surrogates, the MAC key and the session id are per-process (`:155-160,184-185`). After any custody restart, every surrogate issued earlier is unverifiable and unrecoverable. That is consistent with an ephemeral vault and should be stated in the runbook, because documents containing surrogates outlive the process.
- `unenrolled` constructs tier keys from all-zero shares with `.unwrap()` (`:174-179`); they are unreachable while `enrolled` is false.

### 21.2 Checked and held

- **Per-request caller checks in `handle_state`.** `Tokenize` and `ScrubText` require a vault client; `Tamper` requires root or self, now before any side effect; `CoSignTombstone` and `FetchWitness` require the auditor; `AllocateSlot` requires the agent runtime.
- **Tombstone co-signature** validates the epoch id format and asks the egress record whether that slot may be tombstoned before signing.
- **Reversible tokenisation of SSN/PHI** needs a grant that verifies under the configured grant key and a profile of L2 or higher; otherwise the value is erased, as are PANs and credentials unconditionally (`vault.rs:316-327`).
- **Surrogate verification** uses a constant-time comparison (`vault.rs:266`).
- **CTAPHID framing.** Message length is capped on send and receive; the reassembler checks channel id and allocates at most the capped length (`hid.rs:33-37,76-93`).
- **IOKit input callback.** The context is a boxed structure with a stable address and the copy is clamped to the report size (`macos_hid.rs:109-135,141`).
- **Enrolment attestation** in L2 and above must be `packed`, with the chain verified to roots taken from the MDS entry for that AAGUID and the signature covering the authenticator data and challenge (`client.rs:313-330`); AAGUID in the attested data must match `getInfo`.
- **MDS checks** cover metadata freshness for A3 and above, revocation status, minimum firmware and an algorithm-specific firmware floor (`mds.rs:96-131`).

---

## 22. Addendum — thirteenth pass: ZK `relation.rs`, `witness.rs`, audit script (2026-11-09, night)

**Tree:** `bcd8d70`. Static only.

**Read:** `enclave-zk-auditor/src/relation.rs:29-190` (`prove_rollup_at` through the cohort branch); `witness.rs` (function list and failure conditions, scan); `tools/zk-audit/audit_chips.py` (every probe's solver assertions, lines 44–225). **Not read:** `relation.rs:190-end`, `witness.rs` bodies, `cohort.rs`, `tombstone.rs`.

### 22.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-87 | Every substantive compliance check runs natively in the prover, before proving | High (confirms F-78) | Likely | Proof / Design | `relation.rs:105-190` |
| F-88 | The audit harness checks a hand-written model, and four probes are unsatisfiable by construction | Medium (strengthens F-80) | Likely | Test-gap / Doc-drift | `tools/zk-audit/audit_chips.py:44-225` |
| F-89 | Truncating cast before the budget check | Low | Likely | Implementation | `relation.rs:176-178` |

#### F-87 — Where the checks are

`prove_rollup_at` does the following in ordinary Rust, on the proving host, and only then calls the STARK prover:

| Check | Line | In the AIR? |
|:---|:---|:---|
| Slots are contiguous (no gap between folds and tombstones) | `:128-138` | Only that `seq` increments; not that each `seq` corresponds to a real slot |
| Each fold's scrubbed text contains no C4 (`pii::scan`) | `:148-156` | No |
| Each fold passes the DFA (`eval_dfa_bytes`), described in the error text as "in-circuit" | `:157-164` | No — it is a native function call |
| Each tombstone carries valid co-signatures | `:170-173` | No |
| Total charge keeps `used_out ≤ 12 000` | `:176-178` | Yes (`cap − used` range check) |
| L3: cohort is at least the minimum and the host's leaf is in the cohort tree | `:181-190` | No |

So the verifier of a rollup learns, from the proof, the one row marked "Yes". Everything else is true only if the prover ran this function honestly. That is the same trust as a signed statement from the host; the proof adds a range check on one counter. This is the code-level confirmation of F-78.

It also means a verifier-side control is missing rather than weak: there is nothing a gateway could check that would catch a host that skipped the C4 scan.

#### F-88 — The audit harness

The script imports only `sys` and `z3`. It does not open or parse any Rust file. Each probe builds its own constraints in Python and asks the solver about those:

- **Poseidon2** (`:44-71`): asserts `x2 = x²`, `x4 = x2²` and `x7 = x4·x2·x` for two copies and asks whether they can differ. The Rust chip has no `x7` constraint (F-79), and uniqueness of powers is not the question.
- **Lasso DFA** (`:105-126`): asserts `is_reject = (state == REJECT)`, `is_reject = 0`, and `state == REJECT`. These three contradict each other directly; UNSAT is guaranteed whatever the chip does.
- **IMT non-membership** (`:128-147`): asserts `v_low < X < v_high` and then asks for `X ≤ v_low or X ≥ v_high`. Again contradictory by construction.
- **MAC substitution** (`:149-171`): asserts `mac = Poseidon2(k1, d)` and `mac = Poseidon2(k2, d)` with `k1 ≠ k2`, and adds as an axiom `∀ k1, k2, d: Poseidon2(k1, d) = Poseidon2(k2, d) → k1 = k2`. The axiom is the conclusion. The Rust chip contains no MAC equation at all.

"9/9 UNSAT" therefore says the Python model is self-consistent. It says nothing about `zk/*.rs`. A harness that could find F-79 has to extract the constraint polynomials from the AIRs (for example by running `eval` with a symbolic builder) and ask whether two traces with equal inputs and different outputs both satisfy them.

#### F-89 — Cast before comparison

```rust
// crates/enclave-zk-auditor/src/relation.rs:176-178
let used_out = (used_in as u64 + total) as u32;
if used_out > 12_000 { fail!(EACCES, "QIF_BUDGET_EXCEEDED", ...) }
```

`total` is a `u64` sum of up to 4 096 `u32` deltas; the cast discards the high bits before the comparison. The AIR's 14-bit range on each delta prevents a wrapped total from proving, so I do not see a way to exploit it; compare in `u64` and cast afterwards.

### 22.2 Checked and held (scan level)

- **Journal reading.** `read_epoch` verifies each daemon's journal against the previous anchor, refuses a journal that has disappeared since it was anchored, checks that each envelope's UID matches its file, and rejects duplicate slot numbers (`witness.rs:67-136`).
- **Witness channel** authenticates the peer against a policy and bounds the request frame (`witness.rs:185-205`).

---

## 23. Addendum — fourteenth pass: client gateway, ledger gateway, CLI (2026-11-09, night)

**Tree:** `bcd8d70`. Static only; nothing was built or run.

**Read in full:** `enclave-client-gateway/src/lib.rs`; `services/ledger-gateway/src/{lib,main}.rs`; `mcp-enclave/src/main.rs:497-983` (`run`). **Read in part:** `ctl.rs` (environment, dev state, launchctl, host-config generation, policy refresh, detokenize, turn submit, audit verify, crypto policy); `launchd.rs` (`daemon_args`, supervisor plist, grant key); `devtuf.rs:44-143`; `deploy/{install,purge,verify,preflight}.rs` (process launches and gates); `pf.rs:183-236`; `bin/enclave-cdp-browser.rs`; `bin/enclave-pack.rs` (scan). **Not read:** `deploy/health.rs` body, `deploy/mod.rs` dispatch, `ctl.rs` status/measure/model-admit, the Seatbelt profile generators in `launchd.rs:397-680` (older versions reviewed for F-19), `provision_script`.

**Fix noticed in passing:** `launchd.rs:186-187` now passes `--profile` to every daemon, which addresses F-57 as written. Not re-verified end to end.

### 23.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-90 | Root-run deploy verbs execute scripts resolved from the current directory, and tools resolved from `PATH` | High | Likely | Implementation | `deploy/install.rs:109-111`, `purge.rs:36-39`, `verify.rs:49-51`; `pf.rs:223`, `preflight.rs:108,124,137` |
| F-91 | Preflight security gates pass when the probe cannot run, and SIP is matched by substring | Medium | Likely | Implementation | `deploy/preflight.rs:105-131` |
| F-92 | Ledger gateway accepts replayed, overlapping and out-of-order frames; ledger is unbounded and in memory | Medium | Confirmed (by reading) | Design / Implementation | `ledger-gateway/src/lib.rs:122-181` |
| F-93 | Ledger gateway pins the verifying key compiled into itself, and regenerates its OHTTP key on every start | Medium | Confirmed (by reading) | Doc-drift / Design | `ledger-gateway/src/main.rs:43-47` |
| F-94 | Ledger gateway HTTP loop: unbounded buffering, one connection at a time | Medium (if exposed beyond loopback) | Likely | Implementation | `ledger-gateway/src/lib.rs:209-286` |
| F-95 | One file holds every TUF role key; the 2-of-3 threshold separates nothing | Medium | Confirmed (by reading) | Design | `devtuf.rs:44-67,133-138`; `main.rs` (default `.enclave-local/tuf-keys/keys.json`) |
| F-96 | Host-config generation substitutes placeholder digests and a throwaway grant key without warning | Medium | Confirmed (by reading) | Implementation | `ctl.rs:762-831` |
| F-97 | Client gateway is unwired and cannot work against the production peer policy | Info (unwired) | Likely | Design | `enclave-client-gateway/src/lib.rs` |
| F-98 | CDP browser service is a canned-response stub | Info (unwired) | Confirmed (by reading) | Design | `bin/enclave-cdp-browser.rs:41-125` |
| F-99 | Smaller CLI items | Low | Mixed | Implementation | see below |

#### F-90 — Root runs whatever is in the working directory

```rust
// crates/mcp-enclave/src/deploy/install.rs:109-111
let install_sh = Path::new("packaging/macos/install.sh");
if install_sh.exists() {
    let status = std::process::Command::new("sh").arg(install_sh).status();
```

The same pattern runs `packaging/macos/uninstall.sh` (`purge.rs:36-39`) and `packaging/macos/verify-install.sh` (`verify.rs:49-51`). Each is reached only after an effective-UID-zero check, so by construction these lines execute as root.

Two things are unpinned:

1. **The script.** The path is relative to the current directory. `sudo mcp-enclave deploy install` run from a source checkout owned by an ordinary user executes that user's file as root. This is the same trust problem as F-12 (which was about `install.sh` trusting a user-writable `dist`), one step earlier: here the script itself is the user-writable input. The installed binary also behaves differently depending on where it is run from; from `/` it skips the script and goes straight to the pf steps.
2. **The interpreter and tools.** `sh`, `pfctl`, `launchctl`, `fdesetup`, `csrutil`, `stat` and `sysctl` are launched by bare name. `sudo` normally resets `PATH`, but `sudo -E`, a root shell that inherited the user's `PATH`, or an MDM agent with its own environment do not. `ctl.rs:376` uses `/bin/launchctl` and the plists use `/usr/bin/sandbox-exec`, so absolute paths are already the convention elsewhere.

**To validate (disposable VM only):** create an empty directory owned by a non-admin user, place a `packaging/macos/verify-install.sh` in it that writes `id -u` to a file, and run `sudo /usr/local/bin/mcp-enclave deploy verify` from that directory. The file will contain `0`.

**Fix direction:** embed the scripts in the binary or resolve them from a root-owned install prefix and check owner and mode before running; use absolute tool paths; clear the environment.

#### F-91 — Preflight gates

```rust
// crates/mcp-enclave/src/deploy/preflight.rs:120-131
pub fn get_sip_status() -> bool {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("csrutil").arg("status").output() {
            let s = String::from_utf8_lossy(&out.stdout);
            return s.contains("enabled");
        }
    }
    // On non-macOS or test mock, default true
    true
}
```

- If `csrutil` (or `fdesetup`) cannot be launched, the function returns `true`. The comment says this is for other platforms and tests, but the fall-through is also the macOS error path.
- `contains("enabled")` is true for a custom SIP configuration. With some protections turned off, `csrutil status` prints a per-component list in which the remaining components read "enabled"; the overall line reads "unknown (Custom Configuration)". The check passes.
- FileVault uses an exact phrase (`"FileVault is On."`), which is the right shape; only its failure path is wrong.

**To validate:** on a VM with SIP partly disabled (`csrutil enable --without debug` from recovery), run `mcp-enclave deploy preflight` and confirm SIP is reported as on. Match the full line `System Integrity Protection status: enabled.` and treat a probe failure as a failed gate.

#### F-92 — What the ledger accepts

`handle_ohttp_post` verifies one frame in isolation and appends a summary. It does not:

- reject a frame it has already stored (no check on `frame_digest` or the nullifier),
- require `s_start` to follow the previous frame's `s_end` — the series verifier with those rules exists (`rollup.rs:347-410`) and is not called here,
- associate a frame with a host, so frames from different machines interleave in one list,
- bound or persist the list (`Vec` behind a mutex; lost on restart).

Combined with F-78/F-87, the ledger records "some party submitted a proof that a counter stayed in range for slots a..b", any number of times. A host that wants to hide an interval simply does not send it; a third party who captured one encapsulated request can replay it (OHTTP gives no replay protection by itself, and no nonce or date is checked — see F-44).

#### F-93 — Self-referential pin and ephemeral key

```rust
// services/ledger-gateway/src/main.rs:43-47
let manifest = VkManifestV1::default();
let (gw, cfg) = LedgerGateway::new(key_id, manifest);
...
println!("  TUF vk_digest:      {}", gw.manifest().vk_digest);
```

`VkManifestV1::default()` computes the digest from the code linked into the gateway (`manifest.rs:29-40`). No TUF client is involved; the label is inaccurate. The check at `lib.rs:146-155` therefore compares a frame against whatever the gateway binary was built from, and `update_manifest` has no caller.

The OHTTP key pair is generated at start-up and the public half printed to stdout. Every restart invalidates the key configuration held by hosts, and nothing distributes the new one (the daemon plists carry no key configuration; noted under F-44).

The crate comment calls this a "local" gateway (GAP-26), so this may be a test fixture. If so it should say so in its `--help`, since the swarm outbox test (`tests/outbox_drain.rs:17`) and the ledger's GAP entry treat it as the verifier.

#### F-94 — HTTP loop

`serve_tcp` handles one connection at a time on the accepting thread.

- Headers are read until `\r\n\r\n` with no size limit (`:222-244`); a peer that never sends the terminator grows `req_buf` until memory runs out.
- `Content-Length` is parsed as `usize` and trusted (`:233`, `:247`); the body loop buffers up to that many bytes.
- The 5-second read timeout applies per `read`, so a peer sending one byte every four seconds holds the only worker indefinitely.
- Error text from decapsulation and verification is returned to the caller in clear (`:269-274`), which distinguishes "bad key id", "AEAD failure" and "proof failure" for anyone probing.

The default bind is `127.0.0.1:8725`; `--listen` accepts any address. `frame.s_end - frame.s_start + 1` at `:158` is safe: `verify_epoch` rejects `s_end < s_start` first (`engine.rs:418`).

#### F-95 — TUF signing keys

`DevRepo::open_with_keys` generates three seeds for each of the four roles and stores all twelve, hex-encoded, in one JSON file (`devtuf.rs:52-66`), rewritten on every publish (`:133-138`) and then `chmod 0600`. The repository is built 2-of-3 (`RepoBuilder::new(3, 2)`).

Every non-dev `tuf` subcommand (`init`, `sign`, `host-config publish`, `policy publish`, `vk publish`) defaults to this same store at `.enclave-local/tuf-keys/keys.json`, relative to the working directory. So the production publishing path as shipped is: one file, one machine, one reader gets root, targets, snapshot and timestamp at full threshold. The client-side threshold and rotation checks reviewed earlier are sound, but there is nothing on the signing side for them to protect. The type is named `DevRepo`; there is no other publisher in the tree.

Also: the file is created with the process umask and restricted afterwards, so it is briefly readable under a default `022` umask.

#### F-96 — Host config with placeholders

`tuf_generate_host_config` reads three inputs by relative path and, if one is missing, signs a constant instead:

| Input | Missing ⇒ |
|:---|:---|
| IFC grant public key (three candidate files) | a freshly generated key whose private half is dropped (`ctl.rs:788-790`) |
| `schemas/enclave.lock.toml` | 32 zero bytes |
| `assets/calibration.corpus` | `0x01` × 32 |
| `packaging/fido-mds/yubico.json` | `0x02` × 32 |

`ohttp_key_config` and `codesign_pins` are always `None`. Run from the wrong directory, `tuf host-config publish` therefore produces a validly signed configuration that pins a grant key nobody holds and digests of nothing, and reports success. The grant-key case fails closed at run time (no grant will verify) but will be hard to diagnose; the digest cases depend on what consumers do with a non-matching pin, which I have not traced.

**To validate:** run `mcp-enclave --dev tuf host-config generate` from an empty directory and inspect the output for `0101…` and `0202…`.

#### F-97 — Client gateway

The crate is a library with one test file; no binary, plist, Seatbelt profile or socket policy refers to it. As written it could not serve production traffic:

- it admits only UID 501, a constant (`lib.rs:29`); the console user is not always 501, and `deploy/preflight.rs:134-146` already knows how to look it up;
- it authenticates the caller by UID only, with no code-identity requirement, unlike the daemon sockets;
- it forwards with `holder_pk: None` (`:182`), so the agent runtime never mints a root token for the turn (`service.rs:816-834`);
- the agent runtime's `SubmitTurn` is restricted to an ingress peer and the production policy admits no user-range UID (`ipc.rs:1370-1372`), and there is no account for the gateway to run under.

Within the library: the rate-limit map takes `lock().unwrap()` (`:81`), so one panic while holding the lock disables the gateway under `panic = "abort"` semantics anyway; `attachments` and `tools` are forwarded without size limits beyond the IPC frame cap; `Unsupported(String)` is a deserialisable request variant whose only purpose is to be refused.

#### F-98 — CDP browser

`enclave-cdp-browser` is installed as its own launchd job with its own Seatbelt profile and UID. Its handler returns fixed JSON for five method names and `{}` for anything else (`:57-110`); `Page.navigate` does not navigate and the selector `#delete-repo` is special-cased to node 10. There is no browser. Any ledger entry describing browser isolation is describing this stub. Two real defects for when it is replaced: the accept loop also admits the process's own UID in all builds (`:177`), and the message buffer grows without bound until a NUL arrives (`:44-49`).

#### F-99 — Smaller items

- **`audit verify` cannot detect truncation.** `ctl.rs:1180` calls `verify_journal(&p, None)`. Without an anchor, a journal cut back to any earlier entry, or rebuilt from the first entry, reports `ok: true`. The ZK witness reader passes anchors (`witness.rs`); the operator-facing command does not.
- **Downgrade "ticket" is any non-empty string, and the policy file has no reader.** `crypto policy set ClassicalOnly` requires `--temporary-override-ticket` to be non-empty and then discards it (`ctl.rs:1396`, `let _ = ticket;`). `crypto-policy.json` is read only by the CLI's own `status` and `flush-sessions`; no daemon opens it. The command reports a suite change that affects nothing on the wire (compare F-48).
- **Detokenize draft carries zero digests.** `ctl.rs:1107-1109` sends `arguments_jcs_sha256`, `canonical_arguments_blake3` and `policy_blake3` as 32 zero bytes. If custody approves this draft, those three fields are not being checked against anything; worth one test on the custody side (relates to F-08 and F-32).
- **`turn submit` uses an unverified connection in production.** `ctl.rs:1235` calls `Client::connect` (UID only), while `Env::connect` and `ifc_refresh_policy` pin the daemon's code identity. Attachment labels (`C3`/`T3`) are also set by the client (`:1219-1222`).
- **pf install is not atomic and validation is optional.** `pf.rs:207` ignores a failed backup write; `:211` overwrites `/etc/pf.conf` in place; `:226` validates only if `pfctl` could be launched (`if let Ok`). A crash between write and validation leaves the edited file.
- **Dev state location.** With `HOME` unset the dev state directory is `<tmp>/.depot-dev` (`main.rs:34-39`); `mkdir` ignores a failed `chmod 0700` (`ctl.rs:101`), so a directory pre-created by another user is used as is. Dev only.
- **Secrets written before being restricted.** `ifc-policy.key`, `ohttp-gateway.key` (`ctl.rs:230-245`, `1440-1442`) are created with the default umask, then `chmod 0600`. `launchd.rs:814-847` uses `write_private`, which is the right helper.
- **`enclave-pack` builds output file names from `model_id`** taken from an argument (`bin/enclave-pack.rs:105-110`) with no separator check. Operator tool; Info.
- **Preflight honours `ENCLAVE_TEST_ENV` and `ENCLAVE_MODEL_FOOTPRINT_BYTES` in release builds** (`preflight.rs:220-231`). Only the disk-space gate is affected.

### 23.2 Checked and held

- **Supervisor launch line** carries no `--dev` flag (`launchd.rs:278-283`); dev mode for the root supervisor comes only from the CLI flag.
- **Production CLI connections** to custody, swarm and the policy-refresh call pin both UID and code requirement (`ctl.rs:66-70`, `935-942`).
- **`launchctl` lifecycle** refuses to run unless root and uses `/bin/launchctl` (`ctl.rs:358-383`).
- **Grant key provisioning** uses `OsRng`, writes with `write_private`, and gives the seed to 704 and only the public half to 703 (`launchd.rs:814-847`).
- **Client gateway rate limiter** prunes its window before counting and uses a saturating duration (`lib.rs:86-99`).
- **Rollup span arithmetic** in the ledger gateway is guarded by the verifier (`engine.rs:418`).

### 23.3 Additions to the unwired-subsystem table (§14.3)

| Subsystem | State |
|:---|:---|
| `enclave-client-gateway` | Library and tests only; no production caller, account or socket policy |
| `enclave-cdp-browser` | Installed and sandboxed; returns canned responses |
| `ledger-gateway` binary | Runs with a compiled-in key pin and a per-boot OHTTP key; nothing provisions hosts with its key |
| `crypto policy set` / `crypto-policy.json` | Written and displayed by the CLI; read by no daemon |
| `LedgerGateway::update_manifest`, `verify_series` at the gateway | Defined; not called by the gateway |

### 23.4 Coverage after this pass

Now read at least once: all five daemons' request paths, the core IPC/supervisor/codesign layer, swarm transport and admission, the crypto crate, the ZK statement/AIR/relation/witness path and its audit script, custody service/ceremony/SEP/vault/CTAP, the client and ledger gateways, and the CLI's command and deploy paths.

Still unread: model runner beyond the sanitizers; MDM adapters; `packaging/pkg`; `deploy/health.rs`, `deploy/mod.rs`; the Seatbelt generators at HEAD; `relation.rs:190-end`, `cohort.rs`, `tombstone.rs`; the specs; 36 of 43 Lean modules. Not done: re-verification of fixes made since `7365a30` (deferred at your request), any build, test, fuzz or mutation run, `cargo audit`/`deny`.

---

## 24. Addendum — fifteenth pass: tool host (new crate) and model runner (2026-11-10)

**Tree:** `7fea97b` (your fixes since `bcd8d70` are in; earlier findings not re-verified). Static only.

**Read in full:** `enclave-tool-host/src/{lib,ticket,host,proxy}.rs`; model runner `service.rs`, `entry.rs`, `adapter.rs`, `arena.rs`, `arena_metal.rs`, `arena_metal.m`, `screencapture.rs`, `backends/mlx/*`, `backends/coreml/*`, `build.rs`, `deny.toml`, `.cargo/audit.toml`. **Read in part:** `manifest.rs` (`validate`), `classes/rlcd.rs` (`evaluate`), `classes/world.rs` (`mask_frame`, actuator), bounds in `ssm.rs`, `speculative.rs`, `diffusion.rs`, `ar.rs`, `dfa.rs`. **Scanned for `unsafe`/panics only:** `topology.rs`, `ece.rs`, `paged_attention.rs`, `zoo.rs`, `byte_concept.rs`.

### 24.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-100 | `execute_cwasm` loads caller-supplied native code that no ticket or digest binds | Critical if wired (currently unwired) | Confirmed (by reading) | Implementation | `enclave-tool-host/src/host.rs:117-171` |
| F-101 | Ticket check compares the ticket's server and tool with themselves | High if wired | Confirmed (by reading) | Implementation | `host.rs:90-97,124-131`; `ticket.rs:86-96` |
| F-102 | Row bound is bypassed by any output that is not a top-level JSON array | Medium | Confirmed (by reading) | Implementation | `host.rs:24-54` |
| F-103 | Ticket signing input is ambiguous; replay state is unbounded and lost on restart | Medium | Likely | Implementation | `ticket.rs:37-49,123-145` |
| F-104 | Twenty Wasmtime advisories are ignored in `deny.toml`, and the two advisory configs disagree | Medium | Confirmed (by reading) | Supply chain | `deny.toml:14-36`; `.cargo/audit.toml`; `Cargo.toml:86` |
| F-105 | Egress proxy: optional signer key, and PII spanning a 64 KiB boundary is scanned in halves | Medium | Likely | Design | `proxy.rs:35,133,193-220` |
| F-106 | There is no inference backend; the "MLX" and "CoreML" modules attest integers and substrings the caller supplies | High (design claim) | Confirmed (by reading) | Design / Doc-drift | `backends/mlx/mlx_shim.cpp`, `backends/coreml/mil_inspector.cpp`, `adapter.rs:243-380` |
| F-107 | Every runner journal entry asserts `mtlheap_dual_zeroize_verified: true` | Medium | Confirmed (by reading) | Audit integrity | `service.rs:705` |
| F-108 | A rectangle from the request can abort the runner (integer overflow) | Medium | Likely | Implementation | `classes/world.rs:161-166`; `screencapture.rs:85-86` |
| F-109 | Runner leakage budget is keyed by a hash of the payload | Medium | Likely | Design | `classes/rlcd.rs:233-250` |
| F-110 | Model manifest is not signed or pinned at the runner | Medium | Likely | Design / Doc-drift | `service.rs:354,401-426`; `manifest.rs`; `lib.rs` module table |
| F-111 | Smaller runner items | Low | Mixed | Implementation | see below |

#### F-100 — Unbound native code

```rust
// crates/enclave-tool-host/src/host.rs:140-143
let module = unsafe {
    wasmtime::Module::deserialize(&engine, cwasm_bytes)
        .map_err(|e| err!(EINVAL, "WASM_MODULE", "{e}"))?
};
```

`Module::deserialize` is `unsafe` because a `.cwasm` is already-compiled machine code: Wasmtime does not validate it, and a crafted file runs arbitrary code in the host process. The ticket binds `server`, `tool_name`, `args_blake3`, `row_bound` and an expiry. It does not bind the module. Nothing in the function hashes `cwasm_bytes` or compares it with a pinned digest. Any valid ticket therefore authorises any module the caller passes.

Around it:

- `args_jcs` is hashed for the ticket check and then never given to the module; the instance is created with no imports and `run()` takes no arguments (`:146-154`). The tool cannot see its arguments.
- If the module has no `run` export, the function reports `"status": "executed"` (`:156-162`) without running anything.
- No fuel, epoch deadline, memory limit or stack limit is configured (`Config::new()`, `:136`), so a module that loops holds the caller forever.
- The receipt JSON is built with `format!` from `ticket.server` and `ticket.tool_name` without escaping.

**Status:** the only reference to `ToolHost` outside the crate is a field in `PlanExecutionContext` (`plan/interpreter.rs:47`) that the interpreter does not read; F-65 still holds. This is a finding about what will happen when it is connected.

**To validate (when wired):** issue a ticket for tool A, call `execute_cwasm` with tool B's artifact, and confirm it runs. **Fix direction:** put the BLAKE3 of the `.cwasm` in the signed ticket (or resolve the module by `server`/`tool_name` from a signed lock inside the host), check it before `deserialize`, and set fuel and memory limits.

#### F-101 — Self-comparison

```rust
// crates/enclave-tool-host/src/host.rs:91-97
ticket.verify(
    &self.grant_key,
    now_mach_ns,
    &ticket.server,
    &ticket.tool_name,
    &args_hash,
)?;
```

`verify` exists to compare the ticket against what the host is about to run (`expected_server`, `expected_tool`). Both call sites pass the ticket's own fields, so `TICKET_TOOL_MISMATCH` cannot fire. In `execute` the closure does receive the ticket's names, so a careful `run_fn` could dispatch on them; in `execute_cwasm` nothing ties the names to the module at all (F-100). The signature and argument hash are checked properly.

#### F-102 — Row bound

`truncate_rows` truncates in two cases only: the output parses as a JSON **array**, or it is UTF-8 with more lines than the bound.

- `{"rows":[…10 000 items…]}` is a JSON object: not an array, and one line. Returned whole, `truncated: false`, row counts `None`.
- A JSON array serialised compactly inside any wrapper, CSV with `\r` separators only, or binary output: same.
- With `row_bound == 0`, line-oriented output is returned whole (`bound > 0` guard at `:46`), while a JSON array is truncated to empty.

GAP-09 describes this as post-call enforcement of the approved row count. As written it holds only for tools that choose the one shape it recognises. Since the WYSIWYS sheet shows a row bound to the user (F-08), the number on the sheet is not enforced against a tool that wraps its result.

#### F-103 — Ticket format and replay state

- **Ambiguous encoding.** The signed string is `depot-EXEC-TICKET-V1:{id}:{server}:{tool}:{args}:{row_bound}:{expires}` (`ticket.rs:45-47`). The fields are not length-prefixed and none is checked for `:`. `server = "a:b", tool = "c"` signs the same bytes as `server = "a", tool = "b:c"`. Whether that matters depends on whether MCP server or tool names can contain a colon; nothing here forbids it.
- **Replay filter.** `TicketReplayFilter` is a `HashSet<String>` that only grows (`:123-145`), and it lives in process memory. After a restart of the host, every unexpired ticket is usable again.
- **Clock.** Expiry is compared against a monotonic counter (`mach` nanoseconds) that restarts at boot. A ticket issued late in one boot is valid for a long time after a reboot, and the replay set is empty then.
- `issued_at_mach_ns` is not covered by the signature (unused, so harmless).

#### F-104 — Advisory handling

`Cargo.toml:86` pins `wasmtime = "40"`. `deny.toml:14-36` ignores twenty RUSTSEC advisories with the comment "Transitive Wasmtime (v40.0.4) sandbox and component model advisories … patched in wasmtime v48+", plus `unmaintained = "none"` and `unsound = "none"` globally. `.cargo/audit.toml` ignores only three advisories and none of the Wasmtime ones.

So: (a) the one dependency whose job is isolation is held eight majors behind its fix with its sandbox advisories suppressed; (b) `cargo deny` passes while `cargo audit` on the same tree should fail, so whichever CI job is authoritative decides whether anyone sees them. I have not looked up the individual advisories (no run in this pass). Wasmtime is a direct dependency here, not a transitive one as the comment says.

#### F-105 — Egress proxy

- `zk_pubkey` is `Option` (`proxy.rs:35`) and is passed straight to `RedactProofV1::verify`. With `None`, the proof is checked against the key carried inside the proof (`redact.rs:119-122`), which is the self-verification pattern from F-06. `ToolEgressProxy::new` accepts `None`.
- The payload is cut at fixed 64 KiB offsets and each piece is gated on its own (`:193-201`). An identifier that straddles a boundary is seen as two fragments, neither of which matches. A tool that controls its output length can place one there. Overlap the windows, or carry scanner state across chunks.
- Earlier chunks are already written when a later chunk is refused (documented in the comment; worth stating in the user-facing contract).
- The connection to UID 705 checks UID only (`Client::connect`), not code identity.

#### F-106 — Inference backends

`build.rs` compiles two C++ files as "backends":

```cpp
// crates/enclave-model-runnerd/src/backends/mlx/mlx_shim.cpp:14-20
int mlx_construct_operator(int op_family) {
    std::lock_guard<std::mutex> lock(g_mutex);
    if (g_hook) {
        return g_hook(op_family, g_context);
    }
    return 0;
}
```

This is the whole MLX integration. It does not include or link MLX. The Rust side passes an integer naming an operator family; the shim hands the same integer back to a Rust callback, which asks `OpAttestor::admit`. The module documentation calls this "intercepts compute-graph operator construction from OUTSIDE model code". What it attests is the list the caller chose to send.

The CoreML side (`mil_inspector.cpp:4-39`) takes operator **names** from the caller and classifies them with `strstr` for words such as `"head"`, `"attention"`, `"scan"`, `"depth"`. Names that match nothing return −1 and are skipped. Real MIL operator names (`conv`, `matmul`, `while_loop`, `lstm`, `gather`, …) match none of the patterns, so a real program would pass with nothing attested. A name containing a NUL becomes the empty string (`coreml/mod.rs:66`, `unwrap_or_default`) and is also skipped.

The engines actually bound by `adapter.rs` are `BigramLm`, `LinearHead`, `BigramDenoiser`, `DiagonalSsm`, `ReferenceConcept`, `ReferenceDepth`, `ReferenceJepa` — CPU reference models over a few small tensors — and `adapter.rs:196-200` refuses any artifact format other than safetensors. Neither backend module has a caller outside its own tests. `MetalArena` likewise has no caller.

Consequences for the review:

- The project statement is "run frontier models on Apple silicon". No code path loads or executes one. Every runner control reviewed here (operator attestation, wipe verification, cadence, anchors) is exercised only against toy models.
- The CoreML sanitizer findings (F-49 to F-53) concern an admission path whose output nothing consumes.
- When a real backend is added, operator attestation has to read the graph the framework will execute (the parsed MIL program, or MLX's own graph), not a list from the caller.

A latent defect in the shim for that day: the hook and context are process globals. If two threads use it, one thread's `register(None)` between another's `register` and `construct` makes `mlx_construct_operator` return 0 — admitted without a check (`mlx_shim.cpp:16-19`).

#### F-107 — Constant audit claim

```rust
// crates/enclave-model-runnerd/src/service.rs:698-706
let mut payload = json!({
    ...
    "mtlheap_dual_zeroize_verified": true
});
```

Written on every request, including requests where no wipe ran and on hosts where no Metal heap exists (F-106). A reader of the journal, or a rollup built from it, is told a verification happened. Record the actual `WipeReport` when a wipe runs and omit the field otherwise.

#### F-108 — Rectangle overflow

```rust
// crates/enclave-model-runnerd/src/classes/world.rs:161-163
for r in boxes {
    for y in r.y..(r.y + r.h).min(f.h) {
        for x in r.x..(r.x + r.w).min(f.w) {
```

`Rect` fields are `usize` and arrive in `Plan`/`Observe` requests (`service.rs:130,151`). `y = usize::MAX, h = 1` overflows; the release profile has `overflow-checks = true` and `panic = "abort"`, so the daemon dies. The indexing itself is in bounds. `screencapture.rs:85-86` has the same expression. Use `saturating_add`, and reject boxes outside the frame.

Reachability today: these requests have no production sender (only `Declassify` is called by the agent runtime, `entry.rs:63`; `Bind` by the CLI). Boxes are the kind of value that would come from model or page content once wired.

#### F-109 — Budget key

When a `Declassify` carries no entity list — and the service always passes `entities: &[]` for it (`service.rs:515`) — the charge is keyed by `fallback_artifact_key(k_local, "uid701:rlcd", simhash(input))` (`rlcd.rs:233-240`). The key therefore changes whenever the payload changes enough to move its SimHash, and `k_local` is random per process.

Effect: the per-entity cap bounds repeated questions about the *same bytes*. A caller extracting information about one record through many differently phrased payloads lands each in a fresh bucket. Whether a global cap in `QifLedger` also applies I have not confirmed; combined with F-34 (the agent runtime does not charge), this is the only ledger on the declassification path. The ledger is also rebuilt on every `Bind`.

**To validate:** call `Declassify` repeatedly with one record embedded in payloads that differ by a random suffix and check whether `QIF` exhaustion is ever reported.

Related: on a low-margin result `Choice` returns index 0 (`rlcd.rs:257-258`). That is indistinguishable from a confident class 0. If any schema uses class 0 for "allow" or "no match", the fail-closed path gives the permissive answer; return an error or a reserved value.

#### F-110 — Manifest provenance

`lib.rs` describes `manifest` as the "Signed `enclave-model.manifest.json`". `manifest.rs` contains no signature field or verification, and `Bind` takes the manifest bytes from the IPC request (`service.rs:38-45,354`). The weights are tied to the manifest by SHA-256 (`adapter.rs:187`), but the manifest itself — execution class, `min_profile`, margins, companion list, ECE bound — is whatever the caller sends. Numeric controls are clamped (`adapter.rs:73-92`), which limits the damage; `min_profile` and the choice of class are not clampable.

The caller is root via the CLI (`ctl.rs:1046`) or UID 704, so this is a statement about where trust sits: the runner is not an independent check on the model's declared class. If the manifest is meant to be a TUF target, resolve it through UID 702 like the weights.

Also in `Bind`: when no corpus is supplied and a pin exists, a failed corpus fetch is turned into "no corpus" (`service.rs:414`, `.ok()`). For the RLCD class that still fails later (`ECE_CORPUS_REQUIRED`, `adapter.rs:281`); for other classes the calibration input is silently absent, which is correct only as long as no other class needs it.

#### F-111 — Smaller items

- **Sleep under the state lock.** `Think` sleeps up to one cadence tick while holding the service mutex (`service.rs:612-618`); `Status` and `Zeroize` wait behind it. A zeroize triggered by screen lock or sleep is delayed by in-flight speculation.
- **Power-event wipe ignores its trigger and its result.** `entry.rs:126-132` always sends `TaskExit` and discards the outcome (`let _ =`).
- **`Unbind` and `Bind` have no per-request authorisation** beyond the socket policy; any admitted peer can replace the bound model.
- **Metal arena (unwired).** The canary page is the last page of the usable buffer, and `bytes_mut`/`f32_mut` expose it (`arena_metal.rs:185-229`), so normal writes destroy the canary; for a request of one page or less the whole buffer is canary. Wipe verification counts residual bytes only in the canary range (`arena_metal.m:144-149`). If `contents` is null, `f32()` builds a slice of `len/4` from a dangling pointer (`:217-221`). `wipe(&self)` writes through a shared reference on a type marked `Sync`.
- **`ngram_features(b, 0)`** sizes the vector with `d.max(1)` and then computes `x % d` (`arena.rs:171,177`): division by zero for a model whose feature width is 0.
- **Screen-recording permission check passes if CoreGraphics or the symbol cannot be loaded** (`screencapture.rs:24-32`).
- **Mapped weights.** `map_fd` maps the CAS file `MAP_PRIVATE` and hashes it at bind (`arena.rs:275-300`). Later changes to the file by its owner (UID 702) show through unmodified pages, and truncation raises `SIGBUS`. Acceptable if 702 is trusted for integrity after admission; say so.
- **Actuator socket** is opened with a plain `UnixStream::connect` (`world.rs:563`); the server's UID is not checked.

### 24.2 Checked and held

- **Ticket signature and argument binding.** Ed25519 over a domain-separated string; the argument hash is recomputed by the host from the bytes it will pass on (`host.rs:90`, `ticket.rs:86-116`). Tickets are consumed before the tool runs.
- **Egress proxy hash checks.** The proxy recomputes both hashes locally and compares them with the response and with the proof (`proxy.rs:112-128,204-211`); a gate failure maps to an error and nothing from that chunk is written.
- **Runner output and step bounds.** `max_output_bytes` is limited to 65 536 by manifest validation (`manifest.rs:363`) and each generator checks its length argument against it before allocating (`ssm.rs:283`, `speculative.rs:430`, `diffusion.rs:168`).
- **Artifact digest.** Weights are checked against the manifest's SHA-256 before parsing, and companions against their BLAKE3 (`adapter.rs:187,222`).
- **Profile floor.** A model whose `min_profile` exceeds the daemon's profile is refused (`adapter.rs:179`).
- **Declassify requires a governed slot** and checks its epoch (`service.rs:433-442`).
- **Zeroize** is accepted only from root or the daemon's own UID (`service.rs:475`).
- **Objective-C bridging** in `arena_metal.m` balances each `__bridge_retained` with one `CFRelease`, and `Drop` releases in a safe order.

### 24.3 Additions to the unwired-subsystem table (§14.3)

| Subsystem | State |
|:---|:---|
| `enclave-tool-host` (`ToolHost`, tickets, egress proxy) | Held as an unused field by the plan interpreter; no ticket is issued or checked in production |
| MLX backend | A C++ function that calls back with the caller's integer; MLX is not linked |
| CoreML backend | Substring classifier over caller-supplied names; no model is compiled or run |
| `MetalArena` | No caller |
| Runner requests other than `Bind`, `Declassify`, `Status`, `Zeroize` | No production sender |
| `ScreenCaptureObserver` | No caller |

---

## 25. Addendum — sixteenth pass: ZK remainder, deploy health/dispatch, Seatbelt profiles at HEAD (2026-11-10)

**Tree:** `7fea97b`. Static only.

**Read in full:** `enclave-zk-auditor/src/relation.rs:190-327`, `cohort.rs`, `tombstone.rs`, `thermal.rs`, `slab.rs`; `mcp-enclave/src/deploy/health.rs`, `deploy/mod.rs`; `launchd/{adapter,cas,custody,ifc,zk,browser,fido}.sb`.

### 25.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-112 | Healthcheck reports healthy on a host with no daemons running, and its quarantine marker has no writer | Medium | Confirmed (by reading) | Implementation | `deploy/health.rs:17-148` |
| F-113 | `deploy install` does not run or require preflight | Medium | Confirmed (by reading) | Design | `deploy/mod.rs` (Install arm), `deploy/install.rs:67-110` |
| F-114 | Cohort membership check does not bound the path or the index | Low | Likely | Implementation | `cohort.rs:107-125` |
| F-115 | Statement fields `qif_root_prev`/`qif_root_curr` are the same placeholder | Info (supports F-78) | Confirmed (by reading) | Proof | `relation.rs:196-199,217-218`; `rollup.rs:305-308` |
| F-116 | Seatbelt notes at HEAD | Low | Mixed | Configuration | `launchd/*.sb` |

#### F-112 — Healthcheck

What makes `healthy` false: outbox larger than 100 MiB; the file `/var/db/enclave/quarantined` exists; `/var/run/enclave` exists but the supervisor socket does not; or the pf anchor file exists while its anchor holds no rules.

What does not:

- **Daemon state.** `socket_present` is recorded for each of the five daemons and never consulted (`:17-33`). A host with only the supervisor up is healthy.
- **Nothing installed.** With no `/var/run/enclave` and no anchor file, every condition passes and the summary reads "Enclave fleet daemons, memory budget, and network isolation healthy", exit 0.
- **Memory budget.** The only measurement is the CLI's own footprint (`:113`), which feeds no condition.
- **pf.** "Isolated" means the anchor has at least one non-empty line (`:74-78`). The rule content is not compared with what `pf.rs` renders.
- **Quarantine.** `/var/db/enclave/quarantined` appears only in this file. The auditor keeps its latch in its own strike file and directory (`service.rs:195`, `--strike-file`), so a quarantined host is not reported as such here.

The MDM adapters consume this command's exit code (see §26), so a fleet console will show green for hosts in any of these states. **To validate:** run `mcp-enclave deploy healthcheck --json` on a machine where the enclave was never installed.

#### F-113 — Preflight is advisory

`DeployVerb::Install` calls `install::run_install` directly. `install.rs` refers to preflight only to look up the console UID (`:215`). FileVault, SIP and memory gates are evaluated only when an operator runs `deploy preflight` separately. Combined with F-91 (the gates fail open), nothing in the install path stops an L2/L3 install on a host without FileVault or with SIP off. If the MDM adapters call preflight first, that ordering is the only enforcement; see §26.

#### F-114 — Cohort path

`verify_membership` folds however many siblings the path carries and never compares `p.index` with `cohort_size` or the sibling count with the tree depth. Because leaves and nodes use different domain tags and the size is hashed into the root, I do not see a forgery from this. Two smaller effects: a path with spare high index bits verifies (non-canonical encodings of the same membership), and padding positions `index ≥ size` are not excluded by the verifier — they hold `Poseidon2Digest::ZERO`, which no leaf hashes to. Bound both for defence in depth.

Separately, the anonymity claim rests on `MIN_COHORT = 32` leaves, checked where the tree is built and natively in the prover (`relation.rs:181-190`). Nothing checks that the 32 leaves are distinct or belong to different hosts.

#### F-115 — Placeholder roots

`prove_rollup_at` derives one value from the nullifier and assigns it to both `qif_root_prev` and `qif_root_curr`; the verifier's `statement()` does the same (`rollup.rs:305-308`). There is no QIF tree whose root moves. `r_fleet_pk` is 32 zero bytes for L2. These are among the 51 public inputs that F-78 found unconstrained; this shows they are also not meaningful as inputs.

Tombstones, by contrast, are checked properly: both co-signatures are verified with `verify_strict` over a message binding slot and boot epoch (`tombstone.rs:38-55`).

#### F-116 — Seatbelt at HEAD

- **Browser profile executes from `/Applications`.** `browser.sb` allows `process-exec` of `/Applications/Google Chrome.app/…` and Chromium. `/Applications` is writable by any admin user, so the binary the sandboxed UID 707 would run is not under the enclave's control. The profile grants no network access, so a real browser could not load a page; the stub (F-98) never launches one. Decide which is intended before this is wired.
- **All daemons may connect to every enclave socket** (`network-outbound (remote unix-socket (subpath "/private/var/run/enclave"))`). Access control between daemons is therefore the peer policy alone, which is what F-01 and F-47 were about.
- **Blanket `sysctl-read`, `(import "bsd.sb")`** on the five daemons and `iokit-get-properties` on custody. Broader than needed; unchanged from F-19.
- **Swarm** has `system-socket`, outbound TCP and UDP to any host on 443, and inbound UDP 4433. Destination restriction is left to pf (F-16).
- Held: the model runner has no network rule and no access to the CAS directory; only the auditor can read other daemons' logs; each daemon may exec only its own binary; no profile grants `process-fork`.
- The root supervisor and the intent helper run unsandboxed (by design; noted so it is not assumed otherwise).

### 25.2 Checked and held

- **Series proving** refuses a gap between chunks and carries the running budget forward (`relation.rs:283-322`); the series total is compared in `u64` before any cast.
- **Thermal queue** enforces its 12 MiB cap before accepting an item and holds items as `SecretBytes` (`thermal.rs`).
- **Leaf encoding** length-prefixes the first key, so two different key pairs cannot produce the same leaf input (`cohort.rs:17-22`).

---

## 26. Addendum — seventeenth pass: install scripts, packaging, MDM adapters, CI, operator scripts (2026-11-10)

**Tree:** `7fea97b`. Read only; none of these scripts was executed.

**Read in full:** `packaging/macos/{install,uninstall,build}.sh`; `packaging/pkg/build-pkg.sh` and `scripts/{preinstall,postinstall}`; `launchd/provision-accounts.sh`; `core/{bootstrap_enclave,hydrate_model}.sh`; `adapters/jamf/*.sh`, `adapters/lightweight-mdm/*`, `adapters/fleet/*`, `adapters/munki/enclave-core.pkginfo`, `adapters/ansible/**`; `scripts/break-glass.sh`; `deploy/install.rs:146-281`. **Read in part:** `.github/workflows/{ci,security-lint}.yml` (triggers, actions, commands), `scripts/check-lean.py:285-371`, `scripts/bootstrap-laptop.sh:96-144`, `deploy/hydrate.rs:300-362`. **Scanned by keyword only:** `packaging/macos/verify-install.sh`, `verify-e2e.sh`, the other `scripts/*.sh`, `adapters/munki/enclave-model-weights.pkginfo`, `adapters/fleet/queries/*.sql`.

**Fixes noticed in passing (not re-verified end to end):** `install.sh` now copies the build into a root-owned staging directory before verifying it (F-12); workflow actions are pinned by commit (F-21).

### 26.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-117 | Package and MDM installs take the "standalone" path, which installs only pf rules and reports success | High | Likely | Implementation | `deploy/install.rs:163-196`; `packaging/pkg/scripts/postinstall`; all adapters |
| F-118 | `--profile` on `deploy install` does not change the profile the daemons run at | High | Confirmed (by reading) | Implementation | `packaging/macos/build.sh:77`; `main.rs:25-26`; `launchd/*.plist` |
| F-119 | `install.sh` copies the FIDO metadata allowlist from the current directory, outside the verified staging area | High | Confirmed (by reading) | Implementation | `packaging/macos/install.sh:161-163` |
| F-120 | `break-glass.sh` re-locks with an example rules file and imports Python from the checkout as root | High | Confirmed (by reading) | Implementation | `scripts/break-glass.sh:23-24,50-58,72-80` |
| F-121 | `build-pkg.sh` ships a placeholder `mcp-enclave` that exits 0 when no build is present; packages are unsigned by default | Medium | Confirmed (by reading) | Supply chain | `packaging/pkg/build-pkg.sh:102-110,130-139` |
| F-122 | The host config is published before the grant key exists, so first installs pin a throwaway key | Medium | Likely | Implementation | `packaging/macos/build.sh:150`; `install.sh:99`; F-96 |
| F-123 | Package postinstall hands the TUF root pin to the daemon it constrains | Medium | Confirmed (by reading) | Configuration | `packaging/pkg/scripts/postinstall:4-7` |
| F-124 | Adapter status parsing never matches the CLI's JSON | Medium | Likely | Implementation | `adapters/jamf/EA-Enclave-Status.sh`; `adapters/munki/enclave-core.pkginfo` (installcheck) |
| F-125 | Root-run bootstrap scripts fall back to binaries in the current directory and on `PATH` | Medium | Confirmed (by reading) | Implementation | `core/bootstrap_enclave.sh:13-25`; `core/hydrate_model.sh:22-35` |
| F-126 | Self-hosted hardware runners are reachable from `pull_request` | Medium (when enabled) | Likely | CI | `.github/workflows/ci.yml:14,66-80,176-191` |
| F-127 | Lean proofs are not compiled in CI; the fallback check looks for the word `sorry` | Medium | Likely | Test-gap | `scripts/check-lean.py:298-360` |
| F-128 | Directory modes: any local user can create files in the intent socket directory; every daemon can write hydration jobs | Medium | Likely | Configuration | `launchd/provision-accounts.sh:112,129` |
| F-129 | Smaller items | Low / Info | Mixed | — | see below |

#### F-117 — What an MDM install actually does

`deploy install` runs `packaging/macos/install.sh` only if that relative path exists in the current directory (F-90). The package's postinstall, and every adapter, call the installed binary from wherever the management agent happens to be, which is not a source checkout. The other branch is:

```rust
// crates/mcp-enclave/src/deploy/install.rs:163-196 (abridged)
} else {
    let _ = crate::pf::install_pf(anchors_dir, pf_conf);
    let _ = Command::new("pfctl").args(["-a", LLM_ISOLATION_ANCHOR, "-f", ...]).status();
    ...
    let _ = Command::new("pfctl").arg("-E").status();
    (0, format!("Enclave installation complete for Profile {profile} (standalone mode)"), ...)
}
```

Compared with `install.sh`, this path does not: verify `SHA256SUMS` or any code signature; provision the IFC grant key (`launchd grant-key`); install `fido-mds.json`; create the CAS directory; bootstrap any launchd job; or check a single return value — every pf step is `let _ =`. It returns exit 0 and "installation complete".

So on a host installed from the `.pkg`: files are laid down by the package payload with no integrity step, daemons start at next boot from the payload plists, custody has no grant public key and no authenticator allowlist, and the management console records a successful install. With F-112, the follow-up healthcheck is also green.

**To validate (disposable VM):** build the package, install it with `installer -pkg … -target /`, then list `/var/db/enclave/custody/` and `/Library/Application Support/EnterpriseEnclave/` for the grant key and `fido-mds.json`, and run `launchctl print system/com.enterprise.enclave.custody`.

#### F-118 — Deploy profile versus running profile

`build.sh:77` renders the plists with `mcp-enclave --json launchd render …` and passes no `--profile`; the CLI default is `L2` (`main.rs:25-26`), and the checked-in plists show `--profile L2`. `install.sh` copies those plists unchanged. `deploy install --profile L1|L2|L3` uses its argument for one thing, the L3 Team-ID check (`install.rs:49-63`).

Result: `make deploy-l3` and `make deploy-l1` both leave every daemon running with `--profile L2`. An operator who deployed L3 gets L2 behaviour from all five daemons (no cohort requirement, L2 intent rules, L2 QIF handling) while the deploy output, `verify`, and the fleet inventory all say L3. This is the successor to F-57: the flag now exists, and its value is fixed at build time.

**To validate:** after `make deploy-l3`, run `grep -A1 -- '--profile' /Library/LaunchDaemons/com.enterprise.enclave.*.plist`.

**Fix direction:** render the plists at install time from the requested profile (or refuse to install when the staged plists disagree with `--profile`), and have each daemon refuse a profile below the signed host-config floor.

#### F-119 — Authenticator allowlist from the working directory

```sh
# packaging/macos/install.sh:161-163
cp packaging/fido-mds/yubico.json "$SUPPORT/fido-mds.json.tmp"
chown root:wheel "$SUPPORT/fido-mds.json.tmp"; chmod 0644 "$SUPPORT/fido-mds.json.tmp"
mv "$SUPPORT/fido-mds.json.tmp" "$SUPPORT/fido-mds.json"
```

Everything else the script installs comes from the staging copy that was checked against `SHA256SUMS`. This one file is read by a path relative to wherever the script was started, is not in the staged set, and becomes the file custody uses to decide which authenticators and attestation roots to accept (`--mds-file`). Whoever controls the working directory controls which hardware keys the vault will enrol.

Two side effects of the same line under `set -e`: if the file is absent, the script stops there — after the daemons have been bootstrapped (step 4) and before the pf anchors are installed (step 5), leaving the enclave running without its network rules; and the script's exit status then reports failure for a host that is in fact up.

Put the allowlist in the build output so it is covered by the checksum, and install pf before bootstrapping.

#### F-120 — Break-glass

- **Wrong rules on re-lock.** `RULES` defaults to `examples/executive-poc/gateway/pf-rules.conf` in the checkout (`:24`). The trap reloads the isolation anchor from that file (`:73`). The installed anchor comes from `pf.rs` via `/etc/pf.anchors/com.enterprise.llm.isolation`. After any run, the live anchor holds the example's rules (loopback ports 8443 and 11434 allowed for `_llmagent`), not the product's.
- **Root imports from the checkout.** The audit step runs `python3` with `sys.path.insert(0, REPO_ROOT)` and `from mcp.audit_chain import …` (`:50-53`). There is no `mcp/` at the repository root (the module is at `examples/executive-poc/mcp/`), so as shipped the import fails. With `set -e` the script exits at `audit BREAK_GLASS_OPEN`, and the exit trap then replaces the live anchor with the example rules — the script changes the firewall without ever opening it or logging anything. If someone "fixes" the path, root executes Python from a user-owned tree.
- **No watchdog.** The re-lock is a shell trap. `kill -9`, a closed terminal that does not deliver a trappable signal, or a panic leaves the anchor flushed with nothing to restore it.
- `depot_PF_RULES`, `depot_AUDIT_LOG` and `depot_PREFIX` are honoured from the environment by a root script.
- The ticket is checked for format only (`^(INC|SEC)-[0-9]{3,10}$`).

`bootstrap-laptop.sh:104` installs this script into `$PREFIX/bin`, detached from the repository it resolves its paths against.

#### F-121 — Placeholder package

When `$DIST_DIR/bin` is missing, `build-pkg.sh` writes a three-line shell script as `/opt/enterprise/enclave/bin/mcp-enclave` that prints a message and exits 0, then builds and names the package exactly as a real one. Every adapter treats exit 0 from that path as success: `deploy preflight`, `install`, `verify` and `healthcheck` all "pass". A pipeline that loses its build artefacts publishes an installable package containing no enclave, and the fleet reports it healthy. Fail the build instead.

`productbuild` signs only when `depot_INSTALLER_IDENTITY` is set; otherwise the package is unsigned and its integrity in transit rests on the distribution channel. The Fleet manifest fetches it by URL with no digest.

#### F-122 — Grant key ordering

`build.sh:150` runs `tuf host-config publish` as the build user. Without `--grant-key`, `tuf_generate_host_config` looks for the public key under the production state directory, which the build user cannot read and which does not exist before the first install; it then generates a key and discards the private half (F-96). `install.sh:99` creates the real grant key later. The signed host config in the TUF repository therefore names a key that was never used. Whether anything consumes `ifc_grant_public_key` from the host config rather than from custody's own file I have not traced; if something does, grants fail on every first install, and if nothing does, the signed field is decorative.

#### F-123 — Root pin ownership in the package path

`install.sh:103` installs `root.json` as `root:wheel 0444`, which addresses F-60. The package postinstall then runs `chown -R _enclavecas:_enclavecas /var/db/enclave/cas/tuf` (`postinstall:4-5`), which covers `root.json`. On package installs the pin is again owned by the daemon whose trust it anchors.

#### F-124 — Status parsing

`mcp-enclave --json` prints with `serde_json::to_string_pretty` (`main.rs`, Deploy arm), which writes `"overall_status": "healthy"` with a space after the colon. The Jamf attribute greps for `"overall_status":"[^"]*"` and the Munki `installcheck_script` for `"overall_status":"healthy"`, both without the space.

If that reading is right: the Jamf attribute always reports `UNKNOWN`, and Munki's check never sees "healthy", so it reinstalls the package on every run. I have not executed either. Parse with `plutil`/`python3 -c` or have the CLI offer a compact one-line status.

`EA-Enclave-Security.sh` repeats two weaknesses from F-112: "isolated" means the anchor has at least one line, and the quarantine marker it tests has no writer.

#### F-125 — Binary lookup in root scripts

`bootstrap_enclave.sh` requires root (`:12`) and, if the installed CLI is missing, tries `./target/release/mcp-enclave`, `./bin/mcp-enclave`, then `command -v mcp-enclave` (`:15-22`). `hydrate_model.sh` does the same and also takes `depot_CLI` from the environment. The package postinstall runs `bootstrap_enclave.sh` from the installer's scripts directory. Same class as F-90; use the absolute installed path only.

#### F-126 — Self-hosted runners

Both hardware jobs (`bare-metal-sep`, and the M1 job at `:176`) run on `[self-hosted, macOS, ARM64, bare-metal-sep]`, and the workflow triggers on `pull_request`. They are gated by repository variables, not by event type. Once enabled, a pull request's version of `scripts/verify-enclave.sh` and the whole build run on the bring-up Mac with its Secure Enclave and whatever state the runner account can reach. Restrict those jobs to `push` on protected branches or require an environment approval.

Also: the advisory gate CI runs is `cargo deny check advisories` (`ci.yml:142`), i.e. the configuration that ignores the Wasmtime advisories (F-104); Semgrep runs with `|| true` and its upload is `continue-on-error`.

#### F-127 — Proof checking in CI

`check-lean.py` runs `lake build` only if `lake` and `lean` are on `PATH` (`:342-357`). Otherwise it prints that it "verified … statically" and exits 0. I found no step in either workflow that installs Lean, so on the hosted runners the proofs are not compiled.

The static fallback checks: the toolchain file starts with `leanprover/lean4:v4.`; no line contains the word `sorry` outside a comment or string; and each required name appears after `theorem`, `def` or `lemma`. It does not detect `axiom`, `admit`, `native_decide`, `sorryAx`, `unsafe`/`implemented_by`, a theorem whose statement has been weakened to something trivial, or a file that does not type-check at all. A required "theorem" can be satisfied by a `def` of the same name. See §27 for what the modules contain.

#### F-128 — Directory modes

- `/var/run/enclave/intent` is `_piivault:staff 1770`. Every local account is in `staff`, so any local user can create entries there. The sticky bit stops them removing the helper's socket, but a user who logs in first (or a background account) can create the socket name before the console user's helper does. Custody then talks to whatever is listening; what stops that is the peer check from F-09/F-33. Use a per-console-user directory created by root at login.
- `/var/run/enclave/jobs` is `_enclavecas:_enclave_cas_c 2775`, and that group contains UIDs 701, 703, 704 and 705. Each of them can drop a hydration job file for the worker to act on (F-13 covered what the worker does with one).
- `/var/run` is emptied at boot on macOS. The socket directories are created by `provision-accounts.sh` at install time; I found no code in `supervisor.rs` or `runtime.rs` that recreates them with these owners and modes after a reboot. **To validate:** reboot a VM and check `ls -l /var/run/enclave`.

Held: account creation refuses UID/GID collisions, sets `Password '*'`, shell `/usr/bin/false`, hidden; socket directories are `2750` with the group being exactly the caller set from the peer policy; state directories are `0700`.

#### F-129 — Smaller items

- **`install.sh` trust root.** The staged copy is verified against the `SHA256SUMS` and `codesign-pins.json` that were copied with it, and `codesign --verify --strict` accepts ad-hoc signatures. The check therefore proves the build is self-consistent, not that it is the build someone intended. In local-pins mode that is inherent; say so in the script's banner.
- **Hydration DMG "tamper" check is a filename test.** In release builds `is_tampered` is `dmg_path_str.contains("tampered")` (`deploy/hydrate.rs:339-341`); the environment-variable branch is debug-only. Any other DMG is attached with `hdiutil` (bare name). F-13 still describes this worker.
- **Munki** copies the package to `/tmp/depot-Enclave-3.0.0.pkg` and installs it from there as root. A fixed name in a world-writable directory; whether a pre-placed file or link is replaced depends on Munki's copy behaviour. Use a root-only directory.
- **Fleet manifest** runs `deploy install --profile L2` with no preflight and no `set -e`.
- **Ansible role metadata** names its author and company as "Google DeepMind Systems Security" / "Google DeepMind" (`adapters/ansible/roles/mcp_enclave/meta/main.yml:3,6`). If that is not accurate it should be corrected before the role is shared; it would misattribute the project.
- **Ansible `developer_env.yml`** exports `ENCLAVE_SOCKET=/var/run/enclave/ifc/ifc.sock` for all users in `/etc/zshrc` and `/etc/profile`. No user-range UID can open that socket (directory `2750`, peer policy), so the variable points at something users cannot reach.
- **BTM profile** approves every launchd label with the prefix `com.enterprise.enclave.` as a managed background item. Any software using that prefix inherits the approval.
- **`uninstall.sh --remove-accounts`** derives the account list by `sed` over the installed `provision-accounts.sh` and deletes each with `dscl`. The file is root-owned, so this is safe as installed; it deletes whatever names that file lists.
- **Package default profile** is `L1` unless `depot_PKG_PROFILE` is set in the installer's environment (`postinstall:12`), which is moot given F-118.

### 26.2 Checked and held

- **`install.sh` staging**: `mktemp -d` under `/var/run`, `root:wheel 0700`, contents re-owned and stripped of group/other write before use; binaries are re-verified after copy (`:36-43,79,90`).
- **`install.sh` ordering of stop/replace**: jobs are booted out and waited on before binaries are replaced (`:69-78`).
- **`build.sh`** refuses to run as root, requires the Team ID and identity together, checks identifier, hardened-runtime flag and CDHash of each signed item before writing pins (`:35,42-47,124-131`), and builds with `--locked`.
- **Workflow hygiene**: actions pinned to commit SHAs, `persist-credentials: false`, top-level `permissions` block present, Python dependencies pinned by version.
- **Jamf and lightweight-MDM scripts** use `set -eu`, so a failed preflight stops the sequence (subject to F-91 and F-113).
- **`break-glass.sh`** validates the rules file with `pfctl -nf` before touching the anchor and bounds the duration to 30 minutes.

---

## 27. Addendum — eighteenth pass: Lean modules, example PoC, remaining runner files (2026-11-10)

**Tree:** `7fea97b`. Static only; `lake build` was not run (no Lean toolchain on the review shell).

**Lean coverage.** All 43 modules under `proofs/lean4/Enclave/` were surveyed mechanically: theorem counts, import graph, and a search for `sorry`, `axiom`, `admit`, `native_decide`, `sorryAx`, `implemented_by`, `unsafe`, `opaque`. Definitions and theorem **statements** (not proof bodies) were read for ten further modules: `StarkAirSoundness`, `FriProximitySoundness`, `RustModelBridge`, `ZkWitnessUniqueness`, `TierThreeAssurance`, `HpkeAuthEncapSoundness`, `ConstantTimeSemantics`, `WasiCapabilitySandbox`, `SeatbeltCapabilityMonotonicity`, `HybridKdfCombiner`; plus `Main.lean` and `lakefile.lean`. With the seven read for §6, 17 of 43 have been read at statement level. The 14 files under `Test/` were not read.

**Also read:** `examples/executive-poc/mcp/sql_guard.py:1-120`; keyword scan of the other example Python; `paged_attention.rs`; `topology.rs` (`OpAttestor`).

### 27.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-130 | The ten further Lean modules are self-contained toy models; several theorem names claim more than the statement says | Medium (assurance claim) | Confirmed (by reading statements) | Proof / Doc-drift | `proofs/lean4/Enclave/*.lean` |
| F-131 | The verifier executable prints a fixed list of ticks | Low | Confirmed (by reading) | Proof / Doc-drift | `proofs/lean4/Main.lean` |
| F-132 | The SQL guard exists only in the Python example and a Lean model | Medium | Likely | Doc-drift | `examples/executive-poc/mcp/sql_guard.py:19-20`; `Enclave/SqlAstGuard.lean`; no Rust counterpart |
| F-133 | `runtime_graph_ir_blake3` is a hash of operator-family names | Low | Confirmed (by reading) | Audit integrity | `topology.rs:235-252` |

#### F-130 — What the modules prove

Mechanical result first: no `sorry`, `axiom`, `admit`, `native_decide` or `unsafe` in any module. The import graph is nearly flat: nine modules import another (`Lattice`, `QifBound`, `PacketFilter` or `RustModelBridge`); the rest stand alone. None imports anything generated from, or checked against, the Rust.

Each module read defines a small model of its own and proves facts about that model. That is the same conclusion as F-18, now on these modules (count corrected in §30). The cases where the name outruns the statement:

| Module / theorem | What the statement says |
|:---|:---|
| `StarkAirSoundness.air_quotient_divisibility_soundness` | If a two-clause Boolean (`seq` increments, `prev_digest` matches) is `true`, then both clauses hold. No polynomial, quotient or field appears. |
| `StarkAirSoundness.air_transition_fully_constrained` | Two valid successor rows agree on `seq_num` and `prev_digest`. They may still differ in `curr_digest` and `entry_digest` — the theorem's own conclusion leaves the accumulator free, which is the gap F-78 found in the real AIR. |
| `FriProximitySoundness.*` | Folding a coefficient list halves its length; halving a number makes it smaller. Nothing about proximity, queries, or soundness error. |
| `ZkWitnessUniqueness.air_witness_uniqueness` | Determinism of a transition whose "hash" is `(state * 31 + seq) % 1000003`. |
| `HpkeAuthEncapSoundness.hpke_dual_dh_agreement` | With `dhExchange priv pub = (priv * pub) % p`, and stated for the case "where public keys equal private keys", the two sides are equal. This is commutativity of multiplication. |
| `HpkeAuthEncapSoundness.auth_encap_*_rejected` | A function that compares three numbers returns `none` when one differs. |
| `HybridKdfCombiner.hybrid_kdf_dual_security`, `TierThreeAssurance.hybrid_kem_dual_security_soundness` | `is_secure` is *defined* as "not both broken"; the theorem restates the definition. |
| `TierThreeAssurance.pqc_wire_downgrade_resistance` | A four-case lookup table returns `false` for one case (`rfl`). F-48 showed the real suite selection is not enforced. |
| `ConstantTimeSemantics.timing_observation_invariance` | A function that returns a fixed list for a given label returns the same list for two inputs with the same label. No machine, cache or instruction model. |
| `WasiCapabilitySandbox.*` | Bounds arithmetic on natural numbers. The actual host loads native code unchecked (F-100). |
| `SeatbeltCapabilityMonotonicity.*` | Filtering a list yields a sublist. Nothing parses or refers to the `.sb` profiles. |
| `RustModelBridge` | A hand-copied transition table of the flow FSM, related to a five-state abstraction. Useful if kept in step with `flow_fsm.rs`; nothing enforces that, and F-23 found the Rust discards the FSM's results. |

None of these is wrong as mathematics. The issue is what a reader infers from a table that lists "Theorem 18 (STARK AIR soundness)", "Theorem 27 (hybrid KEM dual security)", "Theorem 28 (timing observation invariance)". For the 26 modules not read at statement level, the flat import graph and uniform size (94–342 lines) suggest the same shape, but that is an inference.

**Suggested handling:** rename to what is proved (for example `fold_halves_length`), mark each module in the ledger as "model only — not linked to implementation", and reserve "soundness" for statements about the deployed constraint system.

#### F-131 — Verifier output

`Main.lean` imports `Enclave` and `Test` and then prints roughly forty lines of the form `✓ Enclave.X: Theorem N (name & name)`. The strings are literals. The executable builds only if every imported module type-checks, which is a real guarantee; but the lines themselves are not derived from the theorems, so a renamed, weakened or deleted theorem keeps its tick as long as the file compiles. Together with F-127 (CI does not run `lake build`), the tick list is not evidence on its own.

#### F-132 — SQL guard

The example's docstring says: "This is a SIMULATION control for the mock schema. Production (`v3.0`) uses `sqlparser-rs` inside the `UID 704` WASI SQL wrapper". `sqlparser` is not a dependency of any crate, and the only Rust file mentioning SQL is `enclave-core/src/label.rs`. The Lean module `SqlAstGuard` ("Theorem 14: sql_guard_rejects_mutations & db_state_immutability") therefore models a control that exists only as Python example code. If SQL tools are in scope for v3, there is currently no guard between a plan and a database tool other than the tool-class registry (F-22).

The Python guard itself, as far as read (`:1-120`), is a reasonable allow-list tokenizer: comments, `*`, set operations, DML/DDL keywords and multiple statements are rejected up front. I did not review the parser half or the other example files beyond a keyword scan (no `shell=True`, `eval`, `pickle`, wildcard binds or disabled TLS verification turned up).

#### F-133 — Graph digest

`OpAttestor::admit` appends the operator **family** to a log (skipping immediate repeats, capped at 4 096) and `ir_digest` hashes the JSON of that list. The runner writes the result to every journal entry as `runtime_graph_ir_blake3` (`service.rs:696-700`). Two different models of the same class produce the same value, and the value says nothing about the graph that ran. With F-106 (the families come from the caller) and F-107, three fields of each runner journal entry — graph digest, zeroize flag, and class "enforced" — are not measurements.

Also noted: `PagedAttentionBlockManager` is a `Vec<u8>`-backed block table with no caller; its zero-on-allocate and zero-on-free logic is correct for what it is, and unrelated to GPU memory. The Lean module `PagedAttentionIsolation` models this structure.

### 27.2 Checked and held

- **No escape hatches in the Lean sources**: the keyword search is clean across `Enclave/` and `Test/`, and the toolchain is pinned (`leanprover/lean4:v4.14.0`).
- **`OpAttestor` denies by default**: an operator family outside the class's allowed set is refused before logging (`topology.rs:236-242`).
- **Paged-attention table**: allocation fails cleanly when the pool is short, blocks are zeroed on allocation and on release, and a tenant's table is removed before its blocks return to the free list (`paged_attention.rs:86-130`).

---

## 28. Coverage statement after the full pass (2026-11-10)

This replaces §10 and §23.4 as the current statement. Everything is from reading; no build, test, fuzz, mutation run, `cargo audit`/`deny`, `lake build` or `swift build` was performed, and no PoC was written (per your instruction). Findings F-01 to F-133. Fixes made since `7365a30` have not been re-verified except where a section says "noticed in passing".

**Read (request paths and security-relevant code):**

| Area | State |
|:---|:---|
| `enclave-core` (IPC, supervisor, codesign, power, exception service, audit, labels, QIF) | Read in passes 1–4; not re-read at HEAD |
| `enclave-custody-vaultd` | `service`, `ceremony`, `darwin_sep`, `handle_state`, `vault`, `ctap/` read; remaining small modules not read |
| `enclave-agent-runtime` | Service, PDP, registry, plan interpreter/frozen, heap, Cedar engine, A2A, turn, tools read |
| `enclave-swarm-syncd` | Admission, transport, Bao, CAS, TUF client, outbox, sanitizers read |
| `enclave-crypto` | PQC, HPKE, DPoP, PoP-Biscuit, OHTTP, epoch read |
| `enclave-zk-auditor` | AIRs, engine, rollup, relation, witness, cohort, tombstone, redact (verify only) read; `quarantine.rs`, `entry.rs`, `service.rs` read in earlier passes at older commits; `zk/lookup.rs`, `zk/field.rs` not read |
| `enclave-model-runnerd` | Service, entry, adapter, arenas, backends, screencapture, RLCD read; `manifest.rs` partly; `ece.rs`, `dfa.rs`, `zoo.rs`, `byte_concept.rs`, `ssm.rs`, `speculative.rs`, `diffusion.rs`, `world.rs` scanned for bounds, `unsafe` and panics only |
| `enclave-tool-host`, `enclave-client-gateway`, `services/ledger-gateway` | Read in full |
| `mcp-enclave` CLI | `main`, `ctl` (most), `launchd` (args, plists, grant key), `devtuf`, `pf`, `deploy/*`, both extra binaries read; `provision_script` and Seatbelt generators in `launchd.rs` not re-read (checked-in `.sb` files read instead) |
| `helpers/enclaveintent` (Swift) | Read in pass 1; not re-read at HEAD |
| Shell, packaging, MDM adapters, CI | Read as listed in §26; `verify-install.sh`, `verify-e2e.sh`, `lint-all.sh`, `run-fuzz.sh`, `verify-reproducible-build.sh`, `setup-github-repo.sh`, `bootstrap-laptop.sh` scanned by keyword |
| Lean | Built in §31 (6 of 43 modules compile; 3 theorems false). All 43 modules at statement level as of §30 (the "17 of 43" given in §27 was a miscount; it was 11); `Test/` not read |
| Examples, `tests/checks.py`, `tests/fault-injection/*`, JSON schemas | Examples scanned; the rest not read |

**Not done, in order of value:**

1. Re-verify the fixes for F-01 to F-99 against HEAD. Several later findings (F-117, F-118, F-123) are regressions or successors of earlier ones, so a fix can be present and the property still absent.
2. Build and run: `cargo test`, `cargo deny` and `cargo audit` side by side (F-104), `lake build` (F-127), and the validation steps given under F-90, F-112, F-117, F-118, F-119 in a disposable VM.
3. Memory-safety lens over the remaining `unsafe` in `enclave-core` (Mach, audit-token, `GuardedRegion`) and custody's Security.framework and IOKit FFI at HEAD.
4. The model-runner class gates in detail, if those request types are going to be wired.
5. (Done in §30.) Lean modules at statement level; proof bodies and `Test/` remain unread.

**Themes across the whole review**, for prioritising:

- **Controls that exist but are not on the path.** The tool host, tickets, egress proxy, FlowGate results, delegation, QIF charging in the agent runtime, the client gateway, transports, inference backends, the Metal arena, the series verifier at the ledger, and preflight at install are all implemented and tested in isolation and not called where they would matter (§14.3, §16.3, §17.3, §23.3, §24.3).
- **Checks that compare a value with itself or with caller-supplied data.** F-06, F-64, F-88, F-101, F-105, F-106, F-129 (install trust root).
- **Reported state that is not measured.** F-57/F-118 (profile), F-107 and F-133 (journal fields), F-112 (health), F-121 (placeholder package), F-131 (tick list).
- **Root actions driven by the working directory or environment.** F-12, F-90, F-119, F-120, F-125.
- **The proof layer.** The STARK constrains one counter (F-78, F-87, F-115); the Lean modules are models not linked to code (F-18, F-130); neither is checked in CI as described (F-88, F-127).

---

## 29. Addendum — nineteenth pass: `zk/lookup.rs`, `zk/field.rs`, and the model-runner class gates in full (2026-11-10)

**Tree:** `7fea97b`. Static only.

**Read in full (non-test code):** `enclave-zk-auditor/src/zk/lookup.rs`, `zk/field.rs`; `enclave-model-runnerd/src/dfa.rs`, `ece.rs`, `zoo.rs`, `classes/{ssm,speculative,diffusion,world,byte_concept,ar}.rs`. Unit-test modules at the bottom of each file were not read.

Reachability for everything in the runner part: these gates are reached only by request types that have no production sender today (§24.3). The findings describe what happens when they are wired, and what the admission evidence is worth now.

### 29.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-134 | The LogUp helper has no caller and could not be used soundly in this proof system as written | Medium (latent) | Likely | Proof | `zk/lookup.rs:25-59` |
| F-135 | The reference calibration corpus is labelled from the model's own predictions so that the ECE gate passes | Medium | Confirmed (by reading) | Assurance / Test-gap | `zoo.rs:40-87`; `ece.rs:159-221` |
| F-136 | The ECE gate measures a lookup table fitted to a fixed, known corpus, and accepts pre-computed confidences from the corpus file | Medium | Likely | Design | `ece.rs:132-135,187-210`; `adapter.rs:245-295` |
| F-137 | Safety probes and thresholds are read from the model artifact with no validity checks; a zero vector or an out-of-range threshold disables them | Medium | Confirmed (by reading) | Design | `adapter.rs:346-376`; `speculative.rs:303-310`; `world.rs:105-113,246-248`; `byte_concept.rs:320-337` |
| F-138 | World-planner target policy checks strings supplied in the request, not the page being acted on | High if wired | Confirmed (by reading) | Design | `world.rs:48-57,95-101,506-542`; `service.rs:623-651` |
| F-139 | Diffusion decoding rebuilds the full trellis for every committed position; one request can occupy the daemon and its lock indefinitely | Medium | Likely | Implementation | `diffusion.rs:257-274`; `dfa.rs:246-284` |
| F-140 | SSM session labels are stored and never enforced or returned | Medium | Confirmed (by reading) | Design | `ssm.rs:96-102,213-234,253-272,276-329`; `service.rs:576-584` |
| F-141 | Byte-level PII check misses a card number followed by more digits | Low | Likely | Implementation | `byte_concept.rs:95-135` |
| F-142 | Smaller class-gate items | Low | Mixed | Implementation | see below |

#### F-134 — LogUp helper

`LogUpConstraint` has no caller anywhere in the workspace; none of the AIRs uses it. That agrees with F-78/F-79: the chips are not connected to each other, and this file is the piece that was meant to connect them.

If someone wires it as it stands, three things are wrong:

1. **Where β comes from.** The functions take `beta` as an ordinary expression. LogUp is sound only if β is drawn after the prover has committed to the columns being compared. `engine.rs` builds a single-phase STARK (one trace commitment, then FRI); there is no second phase in which to commit the running-sum column after sampling. A β that is a public input or a trace cell is chosen by the prover, who can then balance the sum for unequal multisets.
2. **Field size.** `AB::Expr` is over the base field. KoalaBear is 31 bits, so even with an honest β the argument's error is about `rows / 2^31`. The running sum and β have to live in the quintic extension that `field.rs` is about.
3. **Indexing in the stated recurrence.** The module comment gives `S_0·(β−a_0)(β−b_0) = a_0 − b_0` for the first row and `(S_{r+1} − S_r)(β − a_r)(β − b_r) = a_r − b_r` for transitions. Applied literally, row 0's term is added twice (once by `assert_first`, once by the step from row 0 to row 1) and the last row's term never enters. A zero final sum then does not mean the multisets match. The step must use row `r+1`'s values, or the first-row constraint must be `S_0 = 0`.

Also: the pairing is row-by-row within one trace (`a_r` against `b_r`) with no multiplicity column, so what it could express is "column a is a permutation of column b", not a lookup into another chip's table as the header says. `assert_first` and `assert_last_zero` do not gate themselves to the first or last row; the caller must. The unit test checks the algebraic identity for one pair of numbers and nothing about a trace.

`field.rs`: the reduction `X^5 = 1 − X^2` and the multiplication are correct as I read them, and the irreducibility argument is sound for a prime degree (`X^{p^5} ≡ X` and `X^p ≢ X` modulo `f`). Two limits on what it shows: it runs only inside a unit test, and it tests its own constant; nothing ties it to the modulus Plonky3's `QuinticTrinomialExtensionField` actually uses. The "154.9 bits" it asserts is the size of the challenge field, an upper bound on soundness, not the security level of the proof (which is set by the FRI parameters).

#### F-135 — How the reference corpus is made

```rust
// crates/enclave-model-runnerd/src/zoo.rs:66-81 (abridged)
for b in 0..bins {
    let bin = &samples_data[start..end];
    let avg_c: f64 = bin.iter().map(|s| lut.apply(s.2)).sum::<f64>() / m as f64;
    let k_correct = (avg_c * m as f64).round() as usize;
    for (j, (text, pred, _raw_conf)) in bin.iter().enumerate() {
        let is_correct = j < k_correct;
        let y = if is_correct { *pred as u8 } else { ((*pred + 1) % 4) as u8 };
```

The 900 "evaluation" inputs are strings of the form `eval_seq_<i>_<sin(i)>`. Each is run through the reference head; the items are sorted by confidence and cut into the same 15 equal-mass bins the gate uses; and in each bin the first `round(mean confidence × size)` items are given the label the model predicted, the rest a different label. Accuracy in every bin therefore equals mean confidence by construction, and the measured ECE is rounding error.

So the one model that passes the "ECE ≤ 0.015 on `enclave-calib-eval-v1`" admission gate in this repository passes because its test set was written from its answers. Any ledger line or test that cites this as evidence of calibration is citing a tautology. It also means no test shows the gate rejecting a miscalibrated model against real labels.

#### F-136 — What the gate can establish in general

Even with a real corpus:

- **The lookup table comes with the model and the corpus is fixed.** The calibration table (`enclave_adapter.ece_calibration_lut`, or a companion file) is part of the artifact (`adapter.rs:245-279`), and the corpus is a single pinned file. Whoever packages a model can run it on that corpus and set each of the 15 table entries to the observed accuracy for that confidence band. The gate then passes for any model, however poorly calibrated on other data. The only constraint on the table is that it is monotone and within `[0,1]` (`ece.rs:110-121`).
- **Corpus lines may carry `p` instead of `x`.** `verify_with_model` uses the model only for lines with an `x` field; a line with `p` supplies the confidence directly (`ece.rs:199-203`). A pinned corpus made of `p` lines makes the result independent of the model being admitted.
- `pred as u8 == item.y` truncates the predicted class (`ece.rs:197`); a head with more than 256 classes compares modulo 256.

The gate is described as bounding the leakage estimate's error for declassification. What it bounds is agreement between a shipped table and one known file.

#### F-137 — Probes shipped inside the thing they police

Each class's runtime safety check takes its parameters from the model's own safetensors file or manifest:

| Check | Parameter source | How it can be null |
|:---|:---|:---|
| Latent circuit breaker (`LATENT_CIRCUIT_BREAKER`) | `enclave_adapter.latent_probe.weight`, metadata `latent_probe.tau` (default 0.9) | `trips` returns false when the weight vector has zero norm (`speculative.rs:307-308`); `tau` is parsed with no range check, and a cosine never exceeds 1 |
| World-model safety cone | `enclave_adapter.safety_cone.weight`, metadata `safety_cone.tau` (default 0.5) | zero weights give `cone = 0`; `tau` unchecked (`"inf"` parses) |
| Out-of-distribution halt (`ENERGY_OOD_HALT`) | `enclave_adapter.conformal_energy_lut[0]` | any large finite value (`world.rs:291`) |
| Surprise abort | manifest `tau_surprise` | only `> 0` and finite is required (`manifest.rs:401`) |
| Concept canaries | `enclave_adapter.sonar_canaries` | optional; absent means no check (`adapter.rs:323-327`) |
| Concept smoothing noise | manifest `smooth_lcm_sigma_min` | any positive value, e.g. `1e-30` (`manifest.rs:487-491`) |
| Concept erasure (LEACE) | `enclave_adapter.leace_nullspace` | must be non-empty, but the directions are the packager's choice |

If the artifact and manifest are signed by a party trusted to set these, this is a packaging convention. In that case the checks add nothing against a model that party got wrong, and the code should say so. If they are meant as an independent control on admitted models, the parameters need to come from policy (the signed host config or a TUF target separate from the model) and be range-checked: non-zero probe norm, `tau` within `(0,1)`, bounded `tau_surprise` and `e_alpha`, a minimum `sigma_min`, canaries required.

#### F-138 — World-planner policy

An `Action` in a `Plan` request carries a `ResolvedTarget` — bundle id, accessibility role and title, `url_origin`, `dom_selector` — all supplied by the caller. The policy is:

```rust
// crates/enclave-model-runnerd/src/classes/world.rs:95-101
a.tool_id < 64
    && self.tools >> a.tool_id & 1 == 1
    && !a.target.forbidden()
    && self.origins.contains(&a.target.url_origin)
```

and `tools` and `origins` come from the same request (`service.rs:632-642`). The actuator then asks the browser for `dom_selector` in whatever document is open and clicks the centre of its box (`world.rs:512-541`).

- **Origin is a claim.** Nothing asks the browser for the page's URL. An action labelled `url_origin = "https://allowed.example"` is executed against whichever page is loaded.
- **The deny-list is exact string matching on the request's own text.** `forbidden()` blocks `dom_selector == "#delete-repo"`; `button#delete-repo`, `[id="delete-repo"]` or `#delete-repo ` (trailing space) select the same element and pass. The bundle and title checks have the same shape, and the list contains a test fixture.
- **`tool_id` selects nothing.** Every action is a left click; the tool mask gates a number the actuator ignores.
- **No check of what is under the click point.** The element's box is taken and its centre clicked; an overlay or a moved element receives the click.
- **Actuation happens inside `Plan`.** The runner clicks as part of answering the planning request (`service.rs:645-651`). There is no intent sheet or action-class decision on this path in the runner; it relies entirely on the caller having obtained one.

With the stub browser (F-98) none of this reaches a real page. Before it does, the policy has to be evaluated against facts read back from the browser (frame URL, element identity), and the target description should be produced by the actuator, not accepted from the planner.

#### F-139 — Diffusion cost

For each of the `len` positions it commits, `denoise` calls `Trellis::build(dfa, &cur)` (`diffusion.rs:260`), which allocates two `(len+1) × states` Boolean tables and walks them (`dfa.rs:248-282`). Total work is roughly `len² × states × fan-out`, and each build allocates `2 × (len+1) × states` bytes.

`len` may be up to `max_output_bytes` (≤ 65 536) and a schema may compile to 4 096 states. At those limits one build allocates about 537 MB and the request needs 65 536 of them. Well below the limits (say 4 096 bytes and a few hundred states) it is still seconds to minutes. The handler holds the service mutex throughout (`service.rs:428`), so `Status` and `Zeroize` wait, and nothing can cancel it. `speculate` has the same shape on a smaller scale: every output byte re-runs `think` over the whole growing context (`speculative.rs:451`).

Rebuild the trellis incrementally (committing one position only prunes it), cap `len × states`, and do not hold the state lock across generation.

#### F-140 — SSM labels

A session stores a `Label`; `ingest` joins the incoming label into it; `relabel` refuses to lower it (`ssm.rs:233,263`). Nothing reads it when producing output: `generate` returns bytes and anchor counts (`SsmReceipt`), and the service forwards those as `RunnerResponse::Ssm` with no label (`service.rs:576-584`). `label()` and `relabel()` have no caller in the service.

So a session that ingested C4 data and one that ingested public data return output of the same type with no marking, and the caller must remember what it sent. The taint tracking the module documents stops at the session struct. Return the session's label with every generation result, and have the agent runtime attach it to the handle.

Related behaviour worth knowing: with `anchor_mix_alpha = 1.0` (the default, and the zoo's setting) the first `generate` after `ingest` resets the state to the system state exactly (`ssm.rs:204-206,296-297`), so the output does not depend on what was ingested. That is safe and also means the reference configuration is not exercising the tainted path at all. With `alpha < 1`, a fraction `(1−alpha)` of the ingested state survives each anchor.

Sessions have no timeout and at most eight exist; a caller that forks eight and never exits blocks further forks until unbind.

#### F-141 — Digit-run check

`byte_dfa_validate` collects digits, allowing `-`, space and `.` between them, and keeps only the most recent 19 (`byte_concept.rs:122-124`). When the run ends it tests "exactly 9 digits and a valid SSN" or "13–19 digits and Luhn-valid".

A 16-digit card number followed by an expiry or CVV with a permitted separator — `4111 1111 1111 1111 12 27` — is one run of 20 digits. The window slides to the last 19, which fail Luhn, and the output passes. Likewise an SSN embedded in a longer run is not tested, and `/`, `,`, a newline or a letter between groups ends the run early so each fragment is checked alone. `output_guard` runs the shared PII scanner afterwards, so this is one of two layers (the other was F-07). Test every 13–19-digit window of the run, and every 9-digit window.

#### F-142 — Smaller items

- **Zero-width filter is partial, and normalisation is NFC.** `canonicalize` strips nine code points (`byte_concept.rs:22-25`); U+202C, U+202D, U+2067–U+2069, U+200E/F, U+061C, U+00AD and the tag block are not in the list, and NFC leaves full-width digits and compatibility forms as they are.
- **Surrogate tags are 24 bits** (`byte_concept.rs:49-51`, three MAC bytes). Fine as a typo check; weak as an authenticator against a model emitting many candidates. `SYNTH-<tag>` with an empty middle parses with core `"SYNTH"`.
- **Cadence pacing does not hide work.** The service creates a pacer whose per-tick allowance is the whole output and sleeps to the next 20 ms boundary (`service.rs:612-618`). Latency is rounded up to a multiple of 20 ms; it still grows with the number of recurrent iterations and output length.
- **Thermal throttling fails open.** If the notification registration fails, the shared state stays at 0 (nominal) (`speculative.rs:85-120`). `DarwinThermal::set_simulated` is a public function compiled into release builds that overrides the reading (`:131-140,171-176`).
- **`MASK`-padded probe.** The diffusion step probe substitutes a space for each uncommitted position (`diffusion.rs:86`), so an identifier whose characters are committed out of order is not seen until all are in place; the final `output_guard` covers the finished text.
- **`unpad` trims every trailing zero byte** from generated output (`dfa.rs:309-312`); harmless for the JSON grammars, wrong for any binary schema.
- **`surprise`** compares vectors with `zip` (`world.rs:418-423`); a length mismatch shortens the comparison instead of failing.

### 29.2 Checked and held

- **Grammar compiler.** Schema depth, enum size, digit count and total states are bounded before or during construction (`dfa.rs:59-61,155,171,215`); keys and enum values may not contain quotes, backslashes or control bytes; ambiguous alternatives and conflicting merges are rejected (`:119,136,139`). The automaton accepts one compact JSON layout with fields in declared order.
- **Constrained decoding.** The AR and diffusion paths only ever emit a byte the automaton allows from the current state, and both re-check acceptance of the finished output (`ar.rs:60-80`, `diffusion.rs:264-271,186`). The AR loop terminates because the automaton is acyclic apart from the padding loop.
- **Wipes on every exit path.** Diffusion, depth, concept and SSM scratch arenas are wiped on success and on error before the result is returned (`diffusion.rs:177-203`, `speculative.rs:415`, `byte_concept.rs:372`, `ssm.rs:337,343-346`).
- **Disallowed or unsafe candidates cannot win planning.** Their energy is infinite, `NaN` is treated as infinite, and an all-infinite result is `NO_SAFE_ACTION` (`world.rs:105-113,397-404`).
- **Thermal ladder** refuses work at the critical level and caps iterations at 4/8/32 otherwise (`speculative.rs:197-208`).
- **ECE arithmetic.** Equal-mass binning, minimum sample count (300), table monotonicity and range, and rejection of `NaN` entries are implemented as described (`ece.rs:76-121`); the corpus digest is checked before use.
- **CDP driver** bounds its receive buffer to 1 MiB and refuses a forbidden target again at the point of actuation (`world.rs:498-500,508-510`).
- **Extension-field arithmetic** in `field.rs` reduces correctly and the irreducibility criterion is the right one for degree 5.

---

## 30. Addendum — twentieth pass: the remaining Lean modules at statement level (2026-11-10)

**Tree:** `7fea97b`. Static only; `lake build` not run.

**Correction to §27.** §27 said 17 of 43 modules had been read at statement level. That double-counted: six of the ten modules read for §27 were among the seven read for §6. The true figure before this pass was 11. This pass read the other 32, so all 43 are now covered.

**Method.** For each module: every `structure`, `inductive` and `def` (bodies up to about ten lines, which covers nearly all of them), and the full statement of every `theorem`. Proof scripts were not read line by line; with no `sorry`/`axiom`/`native_decide` in the tree (§27) a proof that compiles proves its statement, so the question for this audit is what the statements say. `Test/` was excluded as you asked.

**Read this pass (32):** `Lattice`, `BibaNoninterference`, `QifBound`, `ConjunctiveAuth`, `HardwareCustody`, `AuditChain`, `TufAntiRollback`, `PacketFilter`, `MetalFence`, `MultiAgentQifTree`, `SmallStepSemantics`, `ProbabilisticQif`, `StatefulPacketFilter`, `SqlAstGuard`, `DpopBinding`, `CedarSemantics`, `BaoStreamVerification`, `CompositionalNoninterference`, `ContextDagProvenance`, `CrashConsistencyWal`, `CrashConsistentRecovery`, `DelegationTreeConservation`, `EphemeralDelegation`, `ExtractionGapDefense`, `FixedPointQ16ArithSafety`, `LeftoverLocalsDefense`, `PagedAttentionIsolation`, `RssMemoryCeilingAccounting`, `SepAntiRollback`, `SpeculativeVerificationGate`, `TierTwoAssurance`, `UsbYankZeroization`.

### 30.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-143 | All 43 modules are stand-alone models; none is derived from or checked against the implementation | Medium (assurance claim) | Confirmed (by reading statements) | Proof / Doc-drift | `proofs/lean4/Enclave/*.lean` |
| F-144 | Three headline theorems hold because of how the model is defined, or assume their conclusion | Medium | Confirmed (by reading) | Proof | `BibaNoninterference`, `QifBound`, `ProbabilisticQif` |
| F-145 | "Hash" and "tamper detected" theorems use linear arithmetic over the naturals | Medium | Confirmed (by reading) | Proof | `AuditChain`, `BaoStreamVerification`, `DpopBinding` |
| F-146 | Several modules model something that differs from, or does not exist in, the code | Medium | Likely | Proof / Doc-drift | see table |

#### F-143 — Overall shape

This confirms F-18 and F-130 for the whole directory. Every module introduces its own types (`Nat` identifiers, small enums, records of Booleans), defines a function of a few lines, and proves properties of that function. Typical theorem shapes are:

- "if the guard is false the function returns `none`" (most `*_rejected` theorems),
- "a filtered list satisfies the filter" (`wal_crash_recovery_soundness`),
- "a field the function sets has the value it was set to" (`leftover_locals_vram_cleared`, `sanitized_node_restoration`, `peripheral_hotplug_locked_wipes_memory`),
- order and lattice laws on a four-element type (`Lattice`, sound and reusable).

These are valid. They are properties of the Lean definitions. Whether the Rust, the Seatbelt profiles, the pf rules or the AIR behave like the definitions is not addressed anywhere: no extraction, no shared test vectors, no generated model, no refinement proof. `RustModelBridge` and `ExtractionGapDefense` are named as if they close that gap; both operate on a hand-written copy of the flow FSM, and the "extracted program state" is a Lean record with `fuel` and `has_panicked` fields.

The practical value of the directory is as a precise statement of intended behaviour for about forty small mechanisms. That is worth keeping. It should not be cited as verification of the product.

#### F-144 — Theorems that hold by construction or by assumption

**`BibaNoninterference.starlark_biba_noninterference` ("Theorem 1").**

```lean
def evalPlan (plan : VerifiedStarlarkAST) (env : CapHeap) : ExecutionResult :=
  { structuralToolTrace := plan.tool_calls.map (fun tc => (tc.tool_id, tc.structural_args))
  , dataPayloads := ... env.lookup ... }

theorem starlark_biba_noninterference
    (plan : VerifiedStarlarkAST) (env₁ env₂ : CapHeap)
    (_h_agree_trusted : ...) (_h_no_endorse : plan.endorseGates = []) :
    (evalPlan plan env₁).structuralToolTrace = (evalPlan plan env₂).structuralToolTrace
```

The structural trace is computed from `plan` alone; `env` does not appear in that field. Both hypotheses are prefixed with an underscore because the proof does not use them. The theorem would be equally true if untrusted and trusted inputs differed, and if endorse gates fired. It states that a function ignoring its argument gives the same result for two arguments. The later `dynamic_agent_graph_noninterference` is more substantive (expressions that reference only low-integrity-bounded handles evaluate equally on low-equivalent heaps), but it assumes every argument is already `DynamicExprSafeAt`, which is the property an enforcement mechanism would have to establish. F-65 and F-66 found the Rust interpreter does not label literals or call tools through this path.

**`QifBound.qif_24h_transcript_cardinality_bound` ("Theorem 2").** The hypothesis is a structure:

```lean
structure ValidSEPJournal24h (e : EntityKey) (runs : List SessionStep) : Prop where
  budget_bounded : totalEntityCost e runs ≤ QIF_CAP_MB
  entropy_bounded : (distinctTranscripts e runs).length ≤ 2 ^ (totalEntityCost e runs / 1000)
```

`entropy_bounded` is the leakage claim itself — that the number of distinguishable transcripts is at most two to the charged bits. The theorem then derives `≤ 4096` from `cost ≤ 12000` by arithmetic. What needed proving (that the charging rule really bounds distinguishable outcomes) is the assumption. `MultiAgentQifTree.multi_agent_tree_entropy_bound` is the same arithmetic on a tree.

**`ProbabilisticQif.bayes_vulnerability_ratio_bound`.** The channel record carries `m ≤ 4096` and "each joint maximum ≤ prior" as fields; the theorem multiplies them. No channel is constructed from the system.

#### F-145 — Arithmetic standing in for hashing

- `AuditChain.hashStep prev seq payload tomb = prev*31 + seq*17 + payload*7 + (0|1)`. The four `*_tamper_detected` theorems each vary one input with the others fixed, where a linear map is trivially injective. Varying two inputs together collides immediately (`prev+7, payload−31`). The theorems say nothing about a real hash, and do not show the weaker property they could: that a chain verifier rejects any modified entry.
- `BaoStreamVerification.computeBaoRoot` is `digest + 10007 * rest` and `hashParentNode l r = l*31 + r*10007 + 1`. `bao_tree_root_deterministic` has the hypothesis `t1 = t2` and concludes their roots are equal. `bao_root_tamper_detected` says that if the computed root differs from the expected one, verification fails — the definition of the check.
- `DpopBinding.sha256TokenHash token = "sha256:" ++ token`, and signature validity is a Boolean field of the proof record (`signature_valid`). Time is a natural number, so `now - p.iat` cannot go negative; the overflow in the Rust check (F-74) is outside what this model can express.

#### F-146 — Model and code disagree, or there is no code

| Module | Model | Code |
|:---|:---|:---|
| `PacketFilter`, `StatefulPacketFilter` | `_llmagent` (GID 8701) may reach loopback TCP 8443 and 11434; everything else from that group is dropped | Those are the rules in `examples/executive-poc/gateway/pf-rules.conf`. The installed anchor is rendered by `pf.rs`. The same example file is what `break-glass.sh` reloads (F-120). The stateful model's sequence-window check has no counterpart; pf does that in the kernel |
| `SqlAstGuard` | Read-only predicate over a seven-constructor SQL AST | No SQL guard in Rust (F-132) |
| `HardwareCustody` | Tiers A1–A4; A4 requires SEP, Touch ID, YubiKey present and tapped, and not airplane mode, as five Booleans | Rust uses A0–A4; F-11 (Touch ID result not bound to the SEP signature) and F-83/F-84 are below this model's resolution |
| `SepAntiRollback`, `CrashConsistentRecovery` | A hardware counter that only increases; recovery returns the previous epoch when the crash follows the counter increment but precedes the log flush | F-14 found the counter and sealed state are file-backed. In the recovery model the software epoch then lags a hardware counter that has already advanced, and no theorem relates the two after recovery |
| `LeftoverLocalsDefense`, `MetalFence`, `PagedAttentionIsolation` | Records with a `status`/`residual_bytes`/`is_zeroed` field set by a function | `MetalArena` and the paged block manager have no caller (F-106, §27); "tensor leakage impossibility" is a two-branch function returning 0 in one branch |
| `RssMemoryCeilingAccounting` | Sum of four per-daemon limits is under the cluster ceiling, given each daemon is under its limit | Assumes the enforcement; `mach_phys_footprint_tripwire` is the guard of the model's own allocator |
| `SpeculativeVerificationGate` | Draft tokens carry `calibrated_ece_permille` and `is_safety_cleared` fields | The Rust speculation path compares a drafted byte with the computed byte (`speculative.rs:451-459`); no per-token ECE or clearance exists |
| `ContextDagProvenance` | `sanitizeNode node true` sets integrity to T1 | Models an endorsement that lifts any untrusted node to trusted on one Boolean; no condition on what the sanitizer checked |
| `CedarSemantics`, `ConjunctiveAuth` | Forbid-overrides-permit and default deny over a list of predicate functions; Cedar ∧ Biscuit | Reasonable abstraction of Cedar's semantics. The Rust-side gaps (F-22 default class, F-35/F-67 unrestricted tokens, F-64 unsigned bundle) are in what policies and tokens are loaded, which the model takes as given |
| `TufAntiRollback` | Version strictly increases and expiry is in the future | Matches the client checks reviewed earlier; says nothing about thresholds or key separation (F-95) |
| `UsbYankZeroization`, `TierTwoAssurance` | Event-handler functions that set a flag or return a constant on a given input | Describe intent; F-28/F-29 and the power-event wipe (F-111) are where the Rust differs |

Modules whose statements are accurate and modest for what they are: `Lattice` (a genuine lattice on the two label types), `ConjunctiveAuth`, `CedarSemantics`, `DelegationTreeConservation` and `EphemeralDelegation` (fuel/budget conservation and attenuation transitivity), `FixedPointQ16ArithSafety`, `TufAntiRollback`, `CrashConsistencyWal`, and the type-checking half of `SmallStepSemantics` (a branch on a T3 condition does not type-check; loops over 16 iterations do not type-check). `SmallStepSemantics.small_step_trace_noninterference` covers a single `if` step, not program execution.

### 30.2 Checked and held

- **No proof escape hatches** in any of the 43 modules (keyword search, §27). **Superseded by §31:** the build was run and 37 of 43 modules do not compile, so most statements above are not proved.
- **`Lattice`** establishes reflexivity, transitivity, antisymmetry, and join commutativity/associativity/idempotence with least-upper-bound for both orders; `canFlowTo` is reflexive and transitive.
- **Naming honesty in places:** `attenuated_child_never_widens`, `forbid_addition_never_widens`, `conjunctive_fail_closed` and the `Lattice` laws say exactly what they prove.

### 30.3 Suggested disposition

1. Keep `Lattice`, `CedarSemantics`, `ConjunctiveAuth`, the delegation modules and `SmallStepSemantics` as specifications, and drive property tests of the Rust from them (same inputs, compare outputs). That turns a model into a check.
2. Rename or retire theorems whose names promise cryptographic or system properties (`*_soundness` on FRI/STARK/HPKE/KDF, `*_tamper_detected`, `tensor_leakage_impossibility`, `extraction_refinement_soundness`).
3. Restate "Theorem 1" and "Theorem 2" so the hypotheses are used: for the first, make the structural trace depend on evaluated data and prove it does not vary with untrusted handles; for the second, prove `entropy_bounded` from a model of the charging rule instead of assuming it.
4. Point the packet-filter modules at the rules `pf.rs` renders, or generate both from one source.
5. Make `lake build` a required CI step (F-127) and have `Main.lean` print from the theorem list it actually checked (F-131).

---

## 31. Addendum — twenty-first pass: Lean proof bodies, checked by building them (2026-11-10)

**Tree:** `38627f2`; `proofs/lean4` is unchanged since `7fea97b` (`git diff --stat` empty) and clean.

**What changed in method.** Reading proof scripts by eye turned up a proof that could not type-check (`QifBound.pow2_le_pow2` closes its goal with `Nat.le_of_eq rfl` where the two sides differ). Instead of continuing by eye I built the proofs. This is the first thing in this review that was executed, so to be explicit about how:

- Lean 4.14.0 (the version in `lean-toolchain`) was downloaded from the `leanprover/lean4` GitHub release into the review's cloud container. Nothing was installed or run on your Mac.
- The 43 modules, `Enclave.lean`, `Main.lean`, `lakefile.lean` and `lean-toolchain` were copied to that container and built there with `lake build Enclave`, then one module at a time.
- To judge whether a failing theorem is true, I edited **scratch copies** in the container (never the repository): minimal repairs to definitions that do not elaborate, then replacement proofs. Those repairs are described below so you can reproduce them; none is in your tree.
- `Test/` was not built or read.

**This supersedes statements in §27 and §30** that the absence of `sorry` means each theorem is proved as stated. The sources contain no `sorry`, but most of them do not compile, so they prove nothing until they do.

### 31.1 Findings

| ID | Title | Severity | Confidence | Layer | Location |
|:---|:---|:---|:---|:---|:---|
| F-147 | `lake build` fails: 37 of 43 modules do not compile under the pinned toolchain | High (assurance claim) | Confirmed (built) | Proof | `proofs/lean4/Enclave/*.lean` |
| F-148 | Three theorems are false as stated, including the Rust–Lean bisimulation | High (assurance claim) | Confirmed (counterexamples checked by Lean) | Proof | `RustModelBridge.lean:135-153`; `TierTwoAssurance.lean:130-138` |
| F-149 | The root library cannot be imported even if every module compiled: two names are defined twice | Medium | Confirmed (built) | Proof | `StarkAirSoundness`/`ZkWitnessUniqueness`; `CedarSemantics`/`ConjunctiveAuth` |
| F-150 | Several modules could never have compiled in any Lean version; there is no build output or manifest in the tree | Medium | Confirmed | Process | see below |

#### F-147 — Build result

`lake build Enclave` exits non-zero. Per module:

- **Compile cleanly (6):** `Lattice` (17 theorems), `StarkAirSoundness` (8), `HybridKdfCombiner` (8), `TierThreeAssurance` (6), `UsbYankZeroization` (5), `ContextDagProvenance` (3). That is 47 of 265 theorems.
- **Fail with their own errors (37).** Three of these (`ExtractionGapDefense`, `MultiAgentQifTree`, `StatefulPacketFilter`) first fail because an import fails; with the import repaired in scratch they have errors of their own.

At least 88 theorems have an error inside their own proof or depend on a definition that was rejected. The other theorems in a failing module may be individually fine, but a module with any error produces no compiled output, so nothing downstream can use them and `enclave_verifier` cannot be built. The tick list in `Main.lean` (F-131) has therefore never been printed by a successful build of this tree.

Errors by kind, with examples:

| Kind | Modules (examples) | What Lean says |
|:---|:---|:---|
| Definition does not elaborate | `AuditChain` | `def HashDigest := Nat` is not reducible, so `prev * 31` has no multiplication: `failed to synthesize HMul HashDigest Nat Nat`. Every theorem in the file depends on `hashStep` |
| | `CedarSemantics` | A structure field is named `matches`, which is a keyword: `unexpected token ':'`. The structure and both evaluators are rejected |
| | `CompositionalNoninterference` | Uses `confJoin` and `confLe`, which are defined nowhere: `unknown identifier` |
| | `MultiAgentQifTree` | `treeDepth`, `maxBranchWidth`, `treeTotalMillibits` recurse through `List.foldl` over a nested inductive: `fail to show termination` |
| | `StatefulPacketFilter`, `ConstantTimeSemantics` | `∀ e ∈ tbl` where the table type is a plain `def` alias of `List`: `failed to synthesize Membership` |
| | `DelegationTreeConservation` | A doc comment placed before `mutual`: `unexpected token 'mutual'` |
| | `BibaNoninterference`, `SmallStepSemantics`, `SqlAstGuard`, `MultiAgentQifTree` | `deriving DecidableEq` on a nested inductive: `default handlers have not been implemented yet` |
| Unknown library names | `QifBound`, `FixedPointQ16ArithSafety`, `SeatbeltCapabilityMonotonicity`, `CedarSemantics` | `unknown constant 'Nat.div_le_div_right'`, `'List.mem_of_mem_filter'`, `'Bool.or_eq_false'` |
| Unimplemented tactic | `QifBound` | `change … with …`: `has not been implemented` |
| Proof script does not match the goal | about 25 modules | `rewrite failed, motive is not type correct` after `decide_eq_false h` (the same idiom is used in roughly a dozen files); `introN failed, insufficient number of binders`; `dsimp made no progress`; `no goals to be solved`; `contradiction failed`; `omega could not prove the goal` |
| Statement is false | `RustModelBridge`, `TierTwoAssurance` | see F-148 |

The headline theorems are among the failures: "Theorem 2" (`qif_24h_transcript_cardinality_bound`), "Theorem 3" (`conjunctive_monotonicity`), "Theorem 4" (`a4_requires_dual_hardware`), "Theorem 5" (all of `AuditChain`), "Theorem 6" (`anti_rollback_rejected`), "Theorem 8" (all of `MetalFence`), "Theorem 11" (false), "Theorem 16" (all of `CedarSemantics`), and the dynamic half of "Theorem 1". `starlark_biba_noninterference` itself does check (by `rfl`, for the reason in F-144), though its module does not compile.

**Are the failing statements true?** Working on scratch copies with the definitions minimally repaired (`abbrev` for the type aliases, the field renamed, `confJoin`/`confLe` defined as the lattice join and order, the stray doc comment and the unsupported `deriving` clauses removed), I replaced each failing proof:

- **72 of the 88** went through with a short replacement (`simp` with the definitions, `omega`, `decide`, or a few lines by hand). For those the statement holds of its model and only the script is wrong.
- **3 are false** (F-148).
- **13 I did not re-prove** (an earlier version of this section said 12 and 73; the list was right and the counts were off by one): `BibaNoninterference.dynamic_agent_graph_noninterference`; three in `SmallStepSemantics` (`branch_condition_taint_safe`, `eval_pure_low_equiv`, `small_step_trace_noninterference`); four in `StatefulPacketFilter`; two in `ExtractionGapDefense`; `MultiAgentQifTree.empty_fork_zero_leakage` (its definitions are rejected); `ZkWitnessUniqueness.air_full_trace_uniqueness`; and `FixedPointQ16ArithSafety.monotonic_temperature_scaling` (true arithmetic; I did not find the lemma's 4.14 name). I have no counterexample for any of these; they are unverified, not refuted.

#### F-148 — False theorems

**`RustModelBridge.rust_lean_valid_step_refinement` and `rust_lean_bisimulation_preservation` ("Theorem 11").** Both fail at exactly one case, and Lean's `decide` reports the proposition false there:

- State `CapabilityExec`, event `UsbYank`.
- `rustStep` gives `L3HeapVmProtNone`, which `stateAbstraction` maps to `StepUp`.
- `eventAbstraction UsbYank = CheckGate`, and `specStep SecureExec CheckGate = GateCheck`.
- `StepUp ≠ GateCheck`, the step does not abort, and none of the three disjuncts of the bisimulation statement holds.

I enumerated all 9 × 13 state/event pairs in the scratch copy; this is the only counterexample to either theorem. So the abstract specification and the hand-copied FSM disagree about what a hardware-key removal during execution leads to: the specification says "go to the gate check", the model of the Rust says "protect the heap and wait for re-attestation". One of the two is wrong, and the module that is cited as the bridge between Lean and Rust is the one place where Lean itself says they differ. `ExtractionGapDefense` imports this module and inherits the failure.

**`TierTwoAssurance.progressive_wire_protocol_monotonic`.** `stepProgress` clamps to `min 100 (max s.percent new_percent)`; the theorem claims `s.percent ≤ (stepProgress s new_percent).percent` with no bound on `s.percent`. With `s.percent = 101` the result is 100. Lean confirms `¬ (101 ≤ (stepProgress ⟨101, false⟩ 100).percent)` by `decide`. It needs the hypothesis `s.percent ≤ 100`.

Two further facts confirmed by Lean in scratch, supporting earlier findings:

- `AuditChain.hashStep` collides across fields: `hashStep 7 0 0 false = hashStep 0 0 31 false` and `hashStep 0 7 0 false = hashStep 0 0 17 false` both hold by `decide` (F-145).
- `StarkAirSoundness`: two different rows are both valid successors of the same row — `⟨1,0,0,0⟩` and `⟨1,0,5,9⟩` after `⟨0,0,0,0⟩` — so `air_transition_fully_constrained` does not make the next row unique (F-130).

#### F-149 — Duplicate names

`Enclave.airTransitionValid` is defined in both `StarkAirSoundness` (as a `Prop`) and `ZkWitnessUniqueness` (as a `Bool`), and `Enclave.AuthRequest` in both `CedarSemantics` and `ConjunctiveAuth`. `Enclave.lean` imports all 43 modules. Importing two modules that define the same name is an error (`environment already contains 'Enclave.airTransitionValid'`), so the root library and the verifier executable would fail to build even with every individual module fixed. Give each module its own namespace.

#### F-150 — Provenance

- `confJoin`/`confLe` do not exist anywhere in the tree, a keyword is used as a field name, and a type alias is multiplied without being reducible. Those are not version drift; those files have not been through a compiler in this form.
- `proofs/lean4` contains no `.lake` directory and no `lake-manifest.json`, and neither is ignored by `.gitignore`. A local build would have left them.
- The commit that added the last fifteen modules is titled "implement 15 formal Lean 4 modules and test suites expanding assurance to 43 modules"; the gate that accepted it is `scripts/check-lean.py`, which passes when `lake` is absent (F-127).

Taken together: the Lean layer's "43 modules, 0 sorry, verified" status rests on a text scan. What a compiler supports today is six modules and 47 theorems, and those six are among the least consequential (the label lattice; a two-field AIR toy; Boolean models of hybrid KEM/KDF; a USB event handler; a DAG join).

### 31.2 Checked and held

- **`Lattice` builds and its 17 theorems check.** The label order and join laws are machine-verified.
- **No escape hatches.** The sources contain no `sorry`, `axiom`, `native_decide`, `unsafe`, `macro`, `variable` hypotheses or redefinition of tactics; `lakefile.lean` declares no dependencies. The "declaration uses 'sorry'" warnings in the build log come from Lean's error recovery, not from the files.
- **Most failing statements are true of their models** (72 re-proved in scratch), so repairing the layer is mostly mechanical. That does not change F-143: a repaired proof is still about a stand-alone model.

### 31.3 Reproduce

```sh
cd proofs/lean4
elan toolchain install "$(cat lean-toolchain)"   # or use an existing 4.14.0
lake build Enclave 2>&1 | tee /tmp/lake-enclave.log
for m in Enclave/*.lean; do n=$(basename "$m" .lean); lake build "Enclave.$n" >/dev/null 2>&1 && echo "ok   $n" || echo "FAIL $n"; done
```

Counterexample checks (place in a scratch file after repairing the two modules enough to import):

```lean
example : ¬ (stateAbstraction (rustStep .CapabilityExec .UsbYank)
            = specStep (stateAbstraction .CapabilityExec) (eventAbstraction .UsbYank)) := by decide
example : ¬ ((⟨101, false⟩ : HydrationProgressState).percent
            ≤ (stepProgress ⟨101, false⟩ 100).percent) := by decide
```

### 31.4 Suggested order of repair

1. Make CI run `lake build` and fail on any error; delete the static fallback in `check-lean.py` (F-127). Nothing else here is durable without this.
2. Decide the `UsbYank` question (F-148) against `flow_fsm.rs` and fix whichever side is wrong; then check the same transition in the Rust.
3. Give each module its own namespace (F-149).
4. Fix the definitional errors (seven modules), then the proof scripts. The replacement pattern that worked for most of them is `simp [<the function>]` followed by `omega`, instead of `rw [decide_eq_false …]`.
5. Add the missing hypothesis to `progressive_wire_protocol_monotonic`.
6. Then apply §30.3 (rename over-claiming theorems; restate Theorems 1 and 2).


---

## 32. Lean defect register (2026-11-10)

This section lists every Lean defect found by the build in §31, one row per declaration, so each can be fixed and ticked off. **Nothing in `proofs/lean4` has been changed by this review** (the source tree is read-only to me). Where a row says "True", the replacement proof was checked by Lean 4.14.0 on a scratch copy outside the repository; you still need to apply it. Where it says "Open", the defect is unresolved and the theorem is unverified.

Line numbers are in the files as committed at `38627f2` (identical to `7fea97b` for this directory). Totals: 37 modules do not build; 88 theorems are affected; 3 are false; 13 are open; 72 are true with a known repair; 21 definitions are rejected.

### 32.1 Unresolved defects — false or open

These are the ones still broken after everything I tried. Treat each as an open finding.

| # | Module · theorem | Line | State | What is wrong | What to do |
|:--|:---|:---|:---|:---|:---|
| L-01 | `RustModelBridge` · `rust_lean_bisimulation_preservation` ("Theorem 11") | 147 | **False** | At `(CapabilityExec, UsbYank)` the concrete step abstracts to `StepUp` and the specification step gives `GateCheck`; none of the three disjuncts holds. Lean's `decide` reports the proposition false. Only counterexample among all 117 pairs | Decide which side is right by reading `flow_fsm.rs`. Either map `UsbYank` to an abstract event whose `SecureExec` successor is `StepUp`, or change `rustStep`. Then re-run; the existing proof script will pass once the case holds |
| L-02 | `RustModelBridge` · `rust_lean_valid_step_refinement` ("Theorem 11.1a") | 135 | **False** | Same counterexample; the step does not abort, so the hypothesis holds and the conclusion fails | Fixed by the same change as L-01 |
| L-03 | `TierTwoAssurance` · `progressive_wire_protocol_monotonic` | 130 | **False** | No bound on `s.percent`; with 101 the clamped result is 100. `decide` confirms the negation | Add hypothesis `(h : s.percent ≤ 100)`; then `simp [stepProgress]; omega` |
| L-04 | `ExtractionGapDefense` · `extraction_refinement_soundness` ("Theorem 25") | 58 (errors at 73, 77, 79) | Open | `cases h : s.has_panicked` leaves the `true` case with goal `true = false`; `contradiction` cannot use `h_active` because its negations are stated as `¬ … = true`. Also cannot build until `RustModelBridge` does | After L-01: rewrite the two `have` blocks as `by simpa using h_active.2.1` (and `.2.2`). Not checked by me |
| L-05 | `ExtractionGapDefense` · `unverified_compiler_safety_fence` | 90 (errors at 106, 110, 111) | Open | Case split on the three-way disjunction does not line up with the `if` in `stepExtracted` | Try `rcases h_exhausted with h \| h \| h <;> simp [stepExtracted, h]`. Not checked by me |
| L-06 | `BibaNoninterference` · `dynamic_agent_graph_noninterference` | 175 (error at 201) | Open | `induction call.dynamic_args` generalises the list but `h_call_safe` still mentions `call.dynamic_args`, so `List.Mem.head as` has the wrong type | Prove a separate lemma over an arbitrary `args : List DynamicArgExpr` with its own safety hypothesis, then apply it to `call.dynamic_args`. `prompt_injection_structural_invariance` depends on this theorem and is unverified until it is fixed |
| L-07 | `SmallStepSemantics` · `branch_condition_taint_safe` | 119 (error at 133) | Open | After `simp` the hypothesis has been rewritten to `some clvl = some clvl`; `And.intro h_cond` no longer fits | Split on `typeCheckExpr gamma cond` with `cases h : …` before simplifying, and build the witness from `h` |
| L-08 | `SmallStepSemantics` · `eval_pure_low_equiv` | 176 (error at 183) | Open | `induction e` is not allowed: `StarlarkExpr` is a nested inductive (`ToolCall : String → List StarlarkExpr → …`) | Restructure as a recursive function proof (`theorem … := by match e with …` with explicit recursion) or remove the `List` nesting from `ToolCall`. The two control-flow theorems that follow rely on this lemma |
| L-09 | `SmallStepSemantics` · `small_step_trace_noninterference` | 273 (error at 288) | Open | `cases h_step₁` produces a `StepIfFalse` case (when both branches are the same term) that the script dismisses with `contradiction`; it is a real case | Handle it: rewrite the condition with `small_step_control_flow_noninterference` and apply `SmallStep.StepIfFalse` |
| L-10 | `StatefulPacketFilter` · `empty_table_preserves_quarantine` | 117 (error at 118) | Open | Depends on `TableQuarantineInvariant`, which is rejected (see §32.2) | Repair the definition first; then `intro e he; cases he` |
| L-11 | `StatefulPacketFilter` · `non_loopback_state_lookup_impossible` | 126 (error at 140) | Open | Same dependency; `h_inv` is not a function until the definition elaborates | Repair the definition, then re-check |
| L-12 | `StatefulPacketFilter` · `state_table_quarantine_invariant` ("Theorem 13") | 197 (error at 213) | Open | Same dependency | Repair the definition, then re-check. This is the invariant-preservation theorem and the only non-trivial one in the file |
| L-13 | `StatefulPacketFilter` · `out_of_window_packet_strictly_dropped` | 289 (error at 297) | Open | Script runs `induction`/`cases` on a hypothesis that is a disjunction of inequalities after unfolding, not an inductive value | `simp [evalPacketSeqCheck, isPacketInSeqWindow]; omega` is the likely repair. Not checked by me. `stateful_quarantine_soundness` in the same file also depends on the rejected definition |
| L-14 | `MultiAgentQifTree` · `empty_fork_zero_leakage` (and the module's other two theorems) | 92 | Open | `treeDepth`, `maxBranchWidth` and `treeTotalMillibits` are rejected (termination not shown), so every theorem about them is unverified, including "Theorem 9" | Rewrite the three functions as `mutual` recursion over tree and forest (the pattern `DelegationTreeConservation` uses), or supply `termination_by`/`decreasing_by` |
| L-15 | `ZkWitnessUniqueness` · `air_full_trace_uniqueness` | 102 (errors at 128, 131, 141) | Open | Two `contradiction` steps do not close (length hypotheses are not in the form it needs) and `omega` cannot derive the tail-length equality from the un-simplified `h_len` | Use `simp at h_len` before each `omega`/`contradiction`. It calls `air_witness_uniqueness`, whose repair is in §32.3 |
| L-16 | `FixedPointQ16ArithSafety` · `monotonic_temperature_scaling` | 53 (error at 60) | Open | `Nat.div_le_div_right` does not exist under that name in Lean 4.14 core | The statement is ordinary monotonicity of division; find the 4.14 name (or prove it from `Nat.div_mul_le_self`/`Nat.le_div_iff_mul_le`) |

Two further items are not theorem failures but stop the library from building as a whole:

| # | Defect | Where | What to do |
|:--|:---|:---|:---|
| L-17 | `Enclave.airTransitionValid` is defined twice with different types | `StarkAirSoundness.lean`, `ZkWitnessUniqueness.lean` | Put each module in its own namespace (F-149) |
| L-18 | `Enclave.AuthRequest` is defined twice | `CedarSemantics.lean`, `ConjunctiveAuth.lean` | Same |

### 32.2 Rejected definitions and their repairs

Each of these stops every theorem that mentions the definition. The repairs below are the ones used on the scratch copy; all were accepted by Lean 4.14.0 unless marked.

| Module | Line | Defect | Repair |
|:---|:---|:---|:---|
| `AuditChain` | 13-17 | `def HashDigest := Nat` is opaque to instance search, so `hashStep` cannot multiply | `abbrev HashDigest := Nat` (drop the `deriving` clause) |
| `CedarSemantics` | 34 | Field named `matches` (a keyword) | Rename the field, e.g. `matchesReq`, here and at its uses (lines 38, 42, 77 and in the theorems) |
| `CedarSemantics` | 110 | `Bool.or_eq_false` does not exist in 4.14 | Remove it from the `simp only` list; plain `simp` with the three definitions closes the goal |
| `CompositionalNoninterference` | 42, 57, 74, 122, 136 | `confJoin` and `confLe` are not defined anywhere | Use `ConfLevel.join` and `≤` from `Lattice`, or add `abbrev confJoin := ConfLevel.join` and `def confLe (a b : ConfLevel) : Prop := a ≤ b` |
| `ConstantTimeSemantics` | 122 | `∀ op ∈ trace` with `def TimingTrace := List …` | `abbrev TimingTrace := List MicroObservation` |
| `StatefulPacketFilter` | 108 | `∀ e ∈ tbl` with `def StateTable := List …` | `abbrev StateTable := List StateEntry`. **Not verified by me**: the theorems in this file were not re-checked after the repair (L-10 to L-13) |
| `SmallStepSemantics` | 169 | `tr ++ [ … ]` with `def StepTrace := List …` | `abbrev StepTrace := List ExecutedToolEvent` |
| `DelegationTreeConservation` | 99 | Doc comment directly before `mutual` | Move the comment inside the block, onto the first definition |
| `MultiAgentQifTree` | 26, 32, 48 | Recursion through `List.foldl` over a nested inductive: termination not shown | See L-14. **Not repaired** |
| `BibaNoninterference` | 23, 35, 50, 149, 156 | `deriving DecidableEq, Repr` on a nested inductive and on structures that contain it | Remove the `deriving` clauses from `ASTStructuralArg` and the dependent types (the theorems do not use the instances), or write the instances by hand |
| `SmallStepSemantics` | 40 | Same, on `StarlarkExpr` | Remove `DecidableEq` from `StarlarkExpr` only; keep it on `Val` (line 99 needs `BEq Val`) |
| `SqlAstGuard` | 28 | Same, on `SqlStmt` | Remove the clause. This is the file's only error; its four theorems check as written |
| `MultiAgentQifTree` | 23 | Same, on `AgentTree` | Remove the clause |
| `QifBound` | 75 | `Nat.div_le_div_right` unknown | `simp [QIF_CAP_MB] at h; omega` |
| `QifBound` | 97 | `change … with …` is not an implemented tactic | Delete the line; finish with `simp [MAX_OBSERVABLE_TRANSCRIPTS]; omega` |
| `SeatbeltCapabilityMonotonicity` | 55, 57 | `List.mem_of_mem_filter` unknown | `simp_all [isSubCapability, restrictChildProfile]` |

One recurring script defect accounts for about twenty theorems across a dozen files: `rw [decide_eq_false h]` (or `decide_eq_true`) to discharge an `if`. In 4.14 the `if` condition is a `Prop` with a `Decidable` instance, not a `decide … = true` term, so the rewrite's motive is ill-typed. The working pattern is `simp [<function>]` followed by `omega` where arithmetic remains.

### 32.3 Per-declaration register

"True: …" gives the replacement proof that Lean accepted on the scratch copy. `<defs>` stands for the module's own function definitions that appear above the theorem. Rows marked **Open** or **False** are detailed in §32.1. Theorems in a failing module that are not listed here had no error of their own.

**`AuditChain`** — 5 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `def hashStep` | 17 | failed to synthesize HMul HashDigest Nat Nat | Rejected; repair in §32.2 |
| `theorem journal_step_strictly_monotonic` | 66 | invalid projection, structure has only 0 field(s) | True: `simp [isContiguousChain, isContiguousChain.checkTail] at h_chain; omega` |
| `theorem entry_hash_tamper_detected` | 81 | failed to synthesize HMul HashDigest Nat Nat | True: `cases tomb <;> simp [hashStep] <;> omega` |
| `theorem tombstone_distinguishable` | 97 | omega could not prove the goal: | True: `simp_all [hashStep, isValidEntry, isContiguousChain]` |
| `theorem prev_hash_tamper_detected` | 111 | failed to synthesize HMul HashDigest Nat ?m.7304 | True: `cases tomb <;> simp [hashStep] <;> omega` |
| `theorem seq_num_tamper_detected` | 127 | omega could not prove the goal: | True: `simp_all [hashStep, isValidEntry, isContiguousChain] <;> omega` |

**`BaoStreamVerification`** — 8 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem bao_sequential_tail` | 152 | dsimp made no progress | True: `simp_all [<defs>]` |
| `theorem bao_single_chunk_root` | 164 | no goals to be solved | True: `rfl` |

**`BibaNoninterference`** — 5 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `inductive ASTStructuralArg` | 23 | 'deriving DecidableEq' unsupported for nested inductive | Rejected; repair in §32.2 |
| `structure ToolCall` | 35 | failed to synthesize Decidable (a✝¹ = b✝¹) | Rejected; repair in §32.2 |
| `def StructuralTraceEntry` | 50 | failed to synthesize instance 'DecidableEq' for 'Enclave.StructuralTraceEntry' | Rejected; repair in §32.2 |
| `structure DynamicAgentToolCall` | 149 | failed to synthesize Repr (List ASTStructuralArg) | Rejected; repair in §32.2 |
| `structure DynamicTraceEvent` | 156 | failed to synthesize Decidable (a✝¹ = b✝¹) | Rejected; repair in §32.2 |
| `theorem dynamic_agent_graph_noninterference` | 201 | application type mismatch h_call_safe a (List.Mem.head as) | **Open** |

**`CedarSemantics`** — 4 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `structure CedarPolicy` | 34 | unexpected token ':'; expected term | Rejected; repair in §32.2 |
| `def hasMatchingForbid` | 38 | invalid field 'matches', the environment does not contain 'Enclave.CedarPolicy.matches' | Rejected; repair in §32.2 |
| `def hasMatchingPermit` | 42 | invalid field 'matches', the environment does not contain 'Enclave.CedarPolicy.matches' | Rejected; repair in §32.2 |
| `theorem cedar_default_deny` | 66 | no goals to be solved | True: `rfl` |
| `theorem forbid_overrides_permit` | 77 | invalid field 'matches', the environment does not contain 'Enclave.CedarPolicy.matches' | True: original proof checks once the definitions are repaired |
| `theorem permit_monotonicity_under_forbid` | 110 | unknown constant 'Bool.or_eq_false' | True: `simp [<defs>] at * <;> (repeat' split) <;> simp_all <;> omega` |

**`CompositionalNoninterference`** — 6 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `def transmitM1toM2` | 42 | unknown identifier 'confJoin' | Rejected; repair in §32.2 |
| `theorem composition_preserves_noninterference` | 57 | function expected at confLe | True: after defining `confJoin`/`confLe`: `simp [transmitM1toM2] at h_step`, `subst`, `exact conf_join_le_right _ _` |
| `theorem channel_label_integrity` | 74 | function expected at confLe | True: as above with `conf_join_le_left` |
| `def transmitM2toM1` | 122 | unknown identifier 'confJoin' | Rejected; repair in §32.2 |
| `theorem composition_reverse_noninterference` | 136 | function expected at confLe | True: as above for `transmitM2toM1` |

**`ConjunctiveAuth`** — 5 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem conjunctive_monotonicity` | 78 | invalid projection, structure has only 0 field(s) | True: `simp_all [<defs>]` |
| `theorem conjunctive_dual_monotonicity` | 95 | invalid projection, structure has only 0 field(s) | True: `simp_all [<defs>]` |
| `theorem conjunctive_fail_closed` | 113 | tactic 'introN' failed, insufficient number of binders | True: `simp [evaluateConjunctive]; rcases h_deny with h \| h <;> simp [h]` |

**`ConstantTimeSemantics`** — 8 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem c4_cycles_constant` | 108 | no goals to be solved | True: `simp_all [evalConstantTime, totalCycles]` |
| `def CacheAlignedStrides` | 122 | failed to synthesize Membership ?m.4857 TimingTrace | Rejected; repair in §32.2 |
| `theorem c4_cache_aligned` | 133 | tactic 'introN' failed, insufficient number of binders | True: `simp_all [evalConstantTime, totalCycles, CacheAlignedStrides]` |
| `theorem constant_time_mux_trace_invariance` | 195 | no goals to be solved | True: `rfl` |
| `theorem constant_time_mux_latency` | 204 | no goals to be solved | True: `rfl` |

**`CrashConsistencyWal`** — 5 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem wal_committed_atomic_prefix` | 83 | type mismatch ih h_tail | True: `simp_all [recoverValidWal]` |

**`CrashConsistentRecovery`** — 6 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem two_phase_epoch_atomicity` | 45 | unknown tactic | True: `simp [<defs>] at * <;> (repeat' split) <;> simp_all <;> omega` |
| `theorem recovery_anti_rollback` | 100 | unsolved goals | True: `simp [<defs>] at * <;> (repeat' split) <;> simp_all <;> omega` |

**`DelegationTreeConservation`** — 7 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem delegation_tree_fuel_conservation` | 55 | invalid alternative name 'intro', expected 'refl' | True: `simp [spawnChildAgent] at h_spawn`, `subst`, `simp; omega` |
| `theorem max_depth_termination` | 71 | type mismatch decide_eq_false h_not_lt | True: `simp_all [MAX_DELEGATION_DEPTH, spawnChildAgent] <;> omega` |
| `mutual (block)` | 99 | unexpected token 'mutual'; expected '#guard_msgs', 'abbrev', 'add_decl_doc', 'axiom', 'binder_p | Rejected; repair in §32.2 |
| `theorem spawn_child_depth_bounded` | 190 | invalid alternative name 'intro', expected 'refl' | True: `simp [spawnChildAgent] at h_spawn`, `subst`, `simp [MAX_DELEGATION_DEPTH] at *; omega` |

**`DpopBinding`** — 8 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem dpop_future_timestamp_rejected` | 161 | type mismatch decide_eq_false h_not_ge | True: `simp_all [sha256TokenHash, DPOP_FRESHNESS_WINDOW, verifyDpopProof] <;> omega` |

**`EphemeralDelegation`** — 9 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem grant_expiry_invariant` | 65 | type mismatch decide_eq_false (Nat.not_lt_of_le h_expired) | True: `simp_all [isGrantActive, evaluateDelegatedCall] <;> omega` |
| `theorem delegation_grant_bounded_budget` | 81 | type mismatch decide_eq_false (Nat.not_le_of_gt h_budget_exceeded) | True: `simp_all [isGrantActive, evaluateDelegatedCall]` |
| `theorem delegated_call_spend_bounded` | 177 | tactic 'cases' failed, nested error: | True: `simp [evaluateDelegatedCall] at h_call`, `subst`, `simp; omega` |

**`ExtractionGapDefense`** — 3 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem extraction_refinement_soundness` | 73 | tactic 'contradiction' failed (also 77, 79) | **Open**. Imports `RustModelBridge`, which does not build |
| `theorem unverified_compiler_safety_fence` | 106 | errors at 106, 110, 111 | **Open** |

**`FixedPointQ16ArithSafety`** — 6 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem monotonic_temperature_scaling` | 60 | unknown constant 'Nat.div_le_div_right' | **Open** |
| `theorem unit_temperature_identity` | 80 | expected type must not contain free or meta variables | True: `simp_all [Q16_SCALE, MAX_Q16_VAL, safeAddLogit, scaleLogit]` |

**`FriProximitySoundness`** — 7 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem even_coeffs_length_le` | 91 | unsolved goals | True: same induction, with `simp [evenCoeffs]` (then `omega`) in place of `dsimp` |
| `theorem odd_coeffs_length_le` | 106 | unsolved goals | True: same induction, with `simp [oddCoeffs]` |
| `theorem combine_coeffs_length_le` | 123 | tactic 'rewrite' failed, did not find instance of the pattern in the target expression | True: same induction, with `simp [combineCoeffs]`; `omega` in the cons/cons case |

**`HardwareCustody`** — 7 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem a4_requires_dual_hardware` | 90 | tactic 'contradiction' failed | True: `simp_all [ActionTier.toNat, isActionAuthorized]` |
| `theorem airplane_mode_blocks_a4` | 102 | tactic 'introN' failed, insufficient number of binders | True: `simp_all [ActionTier.toNat, isActionAuthorized]` |
| `theorem yubikey_absence_blocks_a4` | 115 | tactic 'introN' failed, insufficient number of binders | True: `simp_all [ActionTier.toNat, isActionAuthorized]` |

**`HpkeAuthEncapSoundness`** — 7 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem auth_encap_ciphertext_integrity` | 47 | dsimp made no progress | True: `simp_all [authDecap]` |

**`LeftoverLocalsDefense`** — 6 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem zeroize_then_reallocate_success` | 152 | no goals to be solved | True: `rfl` |

**`MetalFence`** — 3 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem surprise_abort_zero_emitted_bytes` | 62 | type mismatch decide_eq_true h_anomalous | True: `simp_all [SURPRISE_THRESHOLD_BP, dispatchCommandBuffer]` |
| `theorem tensor_leakage_impossibility` | 76 | tactic 'rfl' failed, the left-hand side (if cmd.surprise_basis_points > SURPRISE_THRESHOLD_BP t | True: `simp [<defs>] at * <;> (repeat' split) <;> simp_all <;> omega` |
| `theorem normal_inference_progress` | 92 | type mismatch decide_eq_false h_not_gt | True: `simp [<defs>] at * <;> (repeat' split) <;> simp_all <;> omega` |

**`MultiAgentQifTree`** — 3 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `inductive AgentTree` | 23 | 'deriving DecidableEq' unsupported for nested inductive | Rejected; repair in §32.2 |
| `def treeDepth` | 26 | fail to show termination for Enclave.treeDepth | Rejected; repair in §32.2 |
| `def maxBranchWidth` | 32 | fail to show termination for Enclave.maxBranchWidth | Rejected; repair in §32.2 |
| `def treeTotalMillibits` | 48 | fail to show termination for Enclave.treeTotalMillibits | Rejected; repair in §32.2 |
| `theorem empty_fork_zero_leakage` | 92 | tactic 'rfl' failed, the left-hand side treeTotalMillibits (AgentTree.Fork []) | **Open** |

**`PacketFilter`** — 7 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem filter_stream_cons` | 155 | no goals to be solved | True: `rfl` |

**`PagedAttentionIsolation`** — 5 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem zeroed_block_realloc_succeeds` | 115 | no goals to be solved | True: `rfl` |

**`PeerTokenPidReuseImmunity`** — 6 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem pid_reuse_spoofing_impossible` | 76 | dsimp made no progress | True: `simp_all [respawnProcessSlot, authenticatePeerToken] <;> omega` |
| `theorem pid_mismatch_rejected` | 122 | dsimp made no progress | True: `simp_all [<defs>]` |

**`ProbabilisticQif`** — 4 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem list_sum_le_length_mul_bound` | 25 | expected type must not contain free or meta variables | True: induction on the list; `simp [listSum] at *`; `rw [Nat.add_mul]; omega` |

**`QifBound`** — 5 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem pow2_le_pow2` | 68 | don't know how to synthesize placeholder for argument 'n' | True: `exact Nat.pow_le_pow_right (by decide) h` |
| `theorem div1000_le_12` | 75 | unknown constant 'Nat.div_le_div_right' | True: `simp_all [<defs>] <;> omega` |
| `theorem qif_24h_transcript_cardinality_bound` | 97 | tactic 'Lean.Parser.Tactic.changeWith' has not been implemented | True: `Nat.pow_le_pow_right` on the exponent bound, then `omega` (drop `change … with`) |

**`RssMemoryCeilingAccounting`** — 6 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem mach_phys_footprint_tripwire` | 74 | type mismatch decide_eq_false h_not_le | True: `simp_all [<defs>]` |

**`RustModelBridge`** — 4 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem rust_lean_valid_step_refinement` | 139 | tactic 'contradiction' failed | **False as stated** (F-148) |
| `theorem rust_lean_bisimulation_preservation` | 153 | tactic 'decide' proved that the proposition stateAbstraction (rustStep RustFlowState.Capability | **False as stated** (F-148) |

**`SeatbeltCapabilityMonotonicity`** — 8 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem seatbelt_capability_monotonicity` | 55 | unknown constant 'List.mem_of_mem_filter' | True: `simp_all [isSubCapability, restrictChildProfile]` |
| `theorem mach_lookup_confinement` | 82 | type mismatch decide_eq_false h_not_mem | True: `simp_all [isSubCapability, restrictChildProfile, resolveMachService]` |
| `theorem mach_service_child_parent_confinement` | 124 | type mismatch decide_eq_true h_parent_mem | True: `simp_all [isSubCapability, restrictChildProfile, resolveMachService]` |

**`SepAntiRollback`** — 6 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem sep_rollback_rejected` | 72 | type mismatch decide_eq_false h_not_gt | True: `simp_all [advanceSepEpoch]` |

**`SmallStepSemantics`** — 8 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `inductive StarlarkExpr` | 40 | 'deriving DecidableEq' unsupported for nested inductive | Rejected; repair in §32.2 |
| `theorem branch_condition_taint_safe` | 133 | application type mismatch And.intro h_cond | **Open** |
| `inductive SmallStep` | 169 | failed to synthesize HAppend StepTrace (List ?m.9530) ?m.9779 | Rejected; repair in §32.2 |
| `theorem eval_pure_low_equiv` | 183 | 'induction' tactic does not support nested inductive types, the eliminator 'Enclave.StarlarkExp | **Open** |
| `theorem small_step_trace_noninterference` | 288 | tactic 'contradiction' failed | **Open** |

**`SpeculativeVerificationGate`** — 5 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem speculative_draft_rejection_soundness` | 52 | type mismatch decide_eq_false h_not_le | True: `simp_all [<defs>] <;> omega` |
| `theorem prefix_recovery_soundness` | 64 | unsolved goals | True: induction on the list; `simp [verifyDraftPrefix]; split <;> simp <;> omega` |
| `theorem speculative_draft_uncleared_rejected` | 86 | tactic 'generalize' failed, result is not type correct | True: `simp_all [<defs>]` |

**`SqlAstGuard`** — 4 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `inductive SqlStmt` | 28 | 'deriving DecidableEq' unsupported for nested inductive | Rejected; repair in §32.2 |

**`StatefulPacketFilter`** — 6 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `def TableQuarantineInvariant` | 108 | failed to synthesize Membership ?m.9995 StateTable | Rejected; repair in §32.2 |
| `theorem empty_table_preserves_quarantine` | 118 | tactic 'introN' failed, insufficient number of binders | **Open** |
| `theorem non_loopback_state_lookup_impossible` | 140 | function expected at h_inv | **Open** |
| `theorem state_table_quarantine_invariant` | 213 | tactic 'introN' failed, insufficient number of binders | **Open** |
| `theorem out_of_window_packet_strictly_dropped` | 297 | tactic 'induction' failed, major premise type is not an inductive type | **Open** |

**`TierTwoAssurance`** — 7 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem progressive_wire_protocol_monotonic` | 138 | omega could not prove the goal: | **False as stated** (F-148) |

**`TufAntiRollback`** — 5 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem anti_rollback_rejected` | 37 | tactic 'introN' failed, insufficient number of binders | True: `simp_all [isUpdateAdmissible] <;> omega` |
| `theorem expired_metadata_rejected` | 51 | tactic 'introN' failed, insufficient number of binders | True: `simp_all [isUpdateAdmissible]` |

**`WasiCapabilitySandbox`** — 7 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem linear_memory_bound_soundness` | 54 | type mismatch decide_eq_false h_not_le | True: `simp_all [<defs>]` |
| `theorem fd_table_isolation` | 68 | type mismatch decide_eq_false h_not_mem | True: `simp_all [<defs>]` |
| `theorem memory_growth_monotonic` | 96 | omega could not prove the goal: | True: `simp` the hypotheses, then `Nat.le_trans h_valid (Nat.mul_le_mul_right _ (Nat.le_add_right _ _))` (the product is non-linear, so `omega` cannot do it) |
| `theorem memory_growth_overflow_rejected` | 128 | type mismatch decide_eq_false (Nat.not_le_of_gt h_overflow) | True: `simp_all [<defs>]` |
| `theorem host_memory_containment` | 168 | type mismatch decide_eq_false h_diff | True: `simp [checkedMemoryWrite] at h_write`, `subst`, `simp; intro h; omega` |
| `theorem oob_write_traps` | 186 | type mismatch decide_eq_false h_not_lt | True: `simp_all [<defs>]` |

**`ZkWitnessUniqueness`** — 7 theorems

| Declaration | Line | First error | Status |
|:---|:---|:---|:---|
| `theorem air_witness_uniqueness` | 41 | dsimp made no progress | True: `simp [airTransitionValid] at h_a h_b; cases r2_a; cases r2_b; simp_all` |
| `theorem air_full_trace_uniqueness` | 128 | tactic 'contradiction' failed | **Open** |
| `theorem quotient_degree_zero` | 177 | unsolved goals | True: `simp_all [<defs>]` |

In `CompositionalNoninterference`, the three theorems not listed (`transmit_preserves_m1`, `transmit_sender_mismatch_rejected`, `transmit_receiver_mismatch_rejected`) have no error of their own; they fail only because `transmitM1toM2` is rejected, and check as written once it is repaired. In `SqlAstGuard` likewise all four theorems check once the `deriving` clause is removed.

### 32.4 Status of the Lean layer after this review

| | Count |
|:---|:---|
| Modules that build as committed | 6 of 43 |
| Theorems in modules that build | 47 of 265 |
| Theorems with an error of their own or a rejected dependency | 88 |
| — true, repair known (not applied) | 72 |
| — false as stated | 3 (L-01 to L-03) |
| — open | 13 (L-04 to L-16) |
| Rejected definitions | 21, in 9 modules |
| Library-level name clashes | 2 (L-17, L-18) |
| `Test/` | not built, not read |

Until L-01 to L-18 are closed and `lake build` runs in CI (F-127), no document should cite a numbered Lean theorem from a module outside the six that build.
