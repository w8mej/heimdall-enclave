# L2 beta roadmap

Status: **Qualified at B9 (2026-12-03);** successor to
[`L1_ALPHA_ROADMAP.md`](L1_ALPHA_ROADMAP.md) and predecessor to
[`L3_ROADMAP.md`](L3_ROADMAP.md). This plan takes the five alpha models to
profile `L2` with a real YubiKey, then to an installed deployment.

Authority: where this plan and a specification differ, the specification
wins (`YKD-15`). Binding sources:
- [FS-703 hardware custody profiles](FEATURE_HARDWARE_CUSTODY_PROFILES.md):
  §3.3 CTAP 2.1, §3.4 chained ceremony, §4.2 `L2`, §5.2 lifecycle, §7.2 FMEA.
- [YubiKey profile tests](YUBIKEY_PROFILE_TESTING.md): the factor matrix.
- `YKD-01..15` custody decisions (captured in FS-703).
- [FS-702 swarm profiles](FEATURE_SWARM_SECURITY_PROFILES.md) §4.2.
- [FS-701 model adapters](FEATURE_POST_AR_MODEL_ADAPTERS.md): profile deadlines.
- [WL-01](featuresdefects/workloads/WL-01-real-model-execution.md) step 4.
- FS-704 and FS-706 where cited.

## 1. Goal and scope

**Beta L2 means:** on one Apple Silicon Mac, all five alpha models serve
requests under `L2` with real Touch ID and a real YubiKey. Every L2 cell of
the factor matrix is proven on the hardware or kept OPEN with its exact
missing authority. The same models then run through an installed fleet:
distinct daemon users, launchd, sandbox and local code-signing pins.

The L2 factor matrix (YubiKey profile tests; FS-703 §3.4):

| Action | Required factors at `L2` |
| --- | --- |
| `A1` | SEP. No key, no prompt |
| `A2` | SEP + Touch ID, or a valid scoped lease. No key |
| `A3` | SEP + fresh Touch ID, then a signed YubiKey UP assertion chained to it |
| `A4` | `A3` + independent OIDC; organization-root `A4` also needs a quorum |

No typed FIDO2 PIN, ever (YKD-01).

**In scope**

- A real YubiKey through the production CTAP 2.1 client in the dev fleet,
  then in the installed fleet.
- L2 enrollment, A3/A4 tier keys and the chained ceremony.
- Key-absent ("airplane-safe") operation.
- Model admission at L2 (guarded encrypted targets), and the installed
  deployment (WL-01 step 4).

**Out of scope, stated so nothing is cut silently.** Each stays an OPEN gate
in the beta release note.

- `L3`: the F-015 travel-downgrade token (`L3`→`L2`), mandatory backup keys
  and silent presence.
- The second-macOS-account checks (fast user switch, A2 recovery by another
  user's Touch ID; YKD-14), moved by owner decision on 2026-12-03. See
  [`L3_ROADMAP.md`](L3_ROADMAP.md).
- FS-702 multi-host mesh beyond one seed and one consumer: peer discovery,
  relays and swarm-wide PoP-Biscuit capabilities. B0 showed (§8) that `L2`
  admits no guarded model locally, so one authenticated `L2` download (a
  dev seed fleet to the serving fleet, over loopback QUIC) is in scope
  (B7).
- YKD-05 fast reinsertion recovery: stays **disabled** (`DECISION_PENDING`).
- Developer ID / Team ID signing and MDM fleet distribution (FS-706). The
  beta uses builder-owned local pins (ADR-022).
- Neural Engine, formal proofs (FS-703 §8), performance targets beyond the
  signed deadlines.

## 2. Where things stand (evidence-bound, YKD-15)

| Area | State | Evidence |
| --- | --- | --- |
| L1 ceremony on real hardware | Proven | Track C receipts |
| YubiKey on this Mac | One unsigned selection touch acknowledged. No credential, assertion or PRF ever run | diagnostics 2026-11-16 |
| L2 custody code | Enrollment begin/activate, A3/A4 tier keys, CTAP 2.1 + hmac-secret, MDS attestation, membership and backups exist. Run in simulation only | software tests |
| Dev fleet transport | Custody built without `macos-hid` (`HID_TRANSPORT_NOT_COMPILED`) | dev fleet logs |
| L2 software suite | Exists, not run in this cycle | `scripts/yubikey-profile-tests.py` |
| L2 model admission | All five models delivered by encrypted transport from an 8-seed dev fleet, hydrated under a custody key lease, admitted and run at `L2`; refusal matrix and cancellation pass at `L2`. Simulated custody, one host (B7, 2026-11-23) | B7 receipts |
| A4 OIDC | Verifier and helper (`helpers/enclaveoidc`) exist. 20 `oidc_session` tests already fail | release note |
| Installed fleet | Nov 6 install removed; installer works on macOS 26 (`30748b6e`) | |

## 3. Strategy

1. **Measure before building.** B0 runs the L2 software suite and an L2
   fleet with simulated hardware, and lists the real refusals. The work
   order comes from what breaks, not from guesses.
2. **Dev fleet first, then installed**, as Track C did: the first live
   hardware run finds bugs (Track C found seven). The installed deployment
   (B8) needs no YubiKey, so it runs in parallel once B0 is done.
3. **Few, batched physical sessions.** All hardware work is grouped into two
   operator sittings (P1, P2), each prepared so it runs end to end without
   rebuilding.
4. **Reuse what the alpha proved.** The dev fleet issues its own authorities
   as it did for the envelope policy (`dev_envelope.rs`). The Track C scripts
   (`pin-local-build.sh`, `track-c-ceremony.sh`) grow L2 modes rather than
   being copied.
5. **Every claim carries its receipt** (YKD-15): source hash, command,
   outputs and exclusions.

## 4. Milestones

Each milestone lists its spec obligations (R-numbers, §9) and its exit. A
milestone closes only with its receipts committed under `docs/releases/`.

### B0 — Baseline and inventory (no hardware)

1. Run `scripts/yubikey-profile-tests.py --mode software --profile L2
   --action all`. Record pass/fail per case. (R21)
2. Run the five-model smoke at `L2` in the dev fleet with simulated
   hardware. Record every refusal, especially the guarded-model path. (R22,
   R23, R24)
3. Trace the L2 custody code paths a real key will exercise:
   enrollment-begin/activate, `A3` chained run, `A4` run, CAS key lease.
   Note which ones simulation bypasses. (R1–R6)
4. Hardware inventory: which YubiKey model(s) and firmware are available,
   and whether they advertise `hmac-secret`/PRF. Ask the operator. (R32)

**Exit:** §8 progress log holds the four inventories and the revised work
list.

### B1 — Real YubiKey in the dev fleet (physical session P1, part 1)

1. `pin-local-build.sh` builds custody with `macos-hid` (as
   `packaging/macos/build.sh` does for `hid`).
2. The dev fleet publishes a fresh `fido-mds-allowlist.json` TUF target, so
   A3/A4 metadata age stays under 72 h at `L2` (`CUSTODY_METADATA_STALE`
   otherwise, YKD-07). (R8)
3. On the key: `scripts/validate-custody-hardware.sh` (GetInfo, attestation
   against the pinned Yubico MDS roots, `hmac-secret`, signature algorithms),
   and hub depth ≤ 1. (R3, R9, R16, R32)

**Exit:** hardware receipt naming AAGUID, firmware, algorithms, PRF support
and attestation result. Any unsupported capability is recorded as a refusal,
not worked around.

### B2 — Dev L2 authority (no hardware)

1. The dev fleet with real custody at `L2` issues its own asset-enrollment
   authority: signed asset policy, policy key, inventory key, host, asset and
   custodian IDs (`provisioning.rs` arguments). This is the `dev_envelope.rs`
   pattern, with the envelope policy extended to `L2`.
2. Host config profile floor `L2`, so no daemon serves below it.

**Exit:** a real-custody fleet starts at `L2` and reports its pre-enrollment
state; restart restores it.

### B3 — L2 enrollment on hardware (P1, part 2)

1. `vault enrollment-begin`: Touch ID, then YubiKey `makeCredential` with
   `hmac-secret`. Attestation verified. Credential, `signCount` high-water
   mark and Touch ID key sealed. (R9, R14)
2. `vault enrollment-activate` with the dev inventory receipt. A3 and A4
   tier keys are created as independent hybrid X25519 + ML-KEM-768 envelopes
   (YKD-11: sizes 1,216 / 2,432 / 1,120 bytes; no silent classical
   fallback). (R4)
3. Refusals on hardware: a device that demands a PIN gets an explicit
   unsupported-path refusal, never L3 input (YKD-01); a Touch ID cancel
   leaves the key unarmed. (R7, R30)

**Exit:** enrollment receipt plus refusal receipts. A restart restores
custody without re-enrollment.

### B4 — L2 `A3` chained ceremony (physical session P2)

The `A3` reveal of sealed SmolLM2 output, as in Track C, now chained:

1. Touch ID signs `d_JCS || nonce || t_start`. Only then does custody send
   `GetAssertion(UP=true)` with `clientDataHash = SHA-256(d_JCS || σ_SEP ||
   t_start)`, over `pinUvAuthProtocol=2` with encrypted `prf`. The whole
   chain sits inside the 10.0 s monotonic cap. The proof tuple
   `(d_JCS, σ_SEP, authData, σ_YK)` is verified. (R2, R3)
2. Only `sk_detok_a3` is reconstructed, for exactly `row_count_bound = 1`,
   and zeroed after. `A3` accepts `C3` only, at most 64 surrogates per epoch,
   3 prompts per 60 s. (R4, R6, R11)
3. `signCount` advances, and a replayed counter is refused. (R9)
4. Refusals on hardware: key absent at `A3`; wrong (unenrolled) key; Touch ID
   cancel (key never arms); YubiKey timeout; key removed mid-ceremony;
   occlusion; stale MDS. (R30, R8)
5. Lifecycle (YKD-02, L2 broad latitude): measure and record lock, sleep and
   key-removal effects. A screen lock wipes sessions and `A2` leases
   (FMEA). (R10, R13)
6. `A2` at `L2`: Touch ID or lease, no key. Route `A2` tool calls through
   the lease (FS-704; an alpha limit). (R29)

**Exit:** ceremony receipts in the Track C shape, the refusal table and the
lifecycle measurements.

**Status (2026-11-22): hardware ceremony and refusals met; three items open.**
Receipts: `docs/releases/track-c-l2-p2-2026-11-22/`.
Met on hardware: the chained A3 reveal (custody `REVEAL` factors
`SEP_WORKLOAD_KEY`, `TOUCH_ID_COREAUTHUI`, `YUBIKEY_UP`; output only in the
secure sheet); refusals for cancel (`TOUCH_ID_CANCELLED`), wrong key
(`YUBIKEY_NO_CREDENTIAL`), key removed mid-ceremony (`DOWNLOAD_WIPED`),
occlusion by screen lock (`UI_OCCLUSION_ABORT`) and key absent at A3
(`FIDO_USB_SELECTION_REVOKED`); the 3-per-60 s limit (`PROMPT_RATE_LIMIT`)
observed. A2 at L2: Touch ID only. Key removal ends custody's hold on the key
until restart (owner decision: follow CC-02, YKD-05 off). Open on hardware:
a YubiKey touch timeout, stale-MDS refusal and signCount replay (both
software-tested: `mds_lifecycle_revocation_firmware_and_staleness`;
`SIGN_COUNT_REGRESSION` in `chained_ceremony` and `ctap_emulator`;
`tests/hw_yubikey.rs` is the candidate hardware run), and the lifecycle
measurements (item 5). A2 tool routing
through the lease stays the alpha limit.

### B5 — L2 `A4` (P2, time-boxed)

1. A dev OIDC authority, independent of custody, through
   `helpers/enclaveoidc` and the existing verifier. Fix the `oidc_session`
   failures it depends on.
2. `A4` bulk reveal: chained ceremony plus OIDC; only `sk_detok_a4` is
   unwrapped. Test that an `A3` unwrap never exposes `sk_detok_a4`. (R4,
   R12)
3. Organization-root `A4` must refuse without a quorum (`QUORUM_POLICY_UNAVAILABLE`).

**Time box:** if a usable independent OIDC authority is not working within
the box, `A4` stays OPEN with refusal evidence (`A4` refuses without OIDC),
and the beta records it as such. It is never claimed.

**Status (2026-11-22): met.** The live A4 ran on real hardware: the
passphrase (60 s), then Touch ID and key touch in a fresh 10 s window,
provisioning the L2 model namespace key; SmolLM2 was then admitted by
authenticated download (receipts in
`docs/releases/track-c-l2-p2-2026-11-22/`).
Earlier status (2026-11-20): built, awaiting P2. `enclave-dev-oidc` (commit
`10857b1a`) is the dev authority: its own process, Ed25519 key and PBKDF2
passphrase verifier; custody reaches it through the unchanged
`NativeIntentOidcProvider` (root-owned session record, TUF target
`custody-oidc-authority-v1.json`, broker cdhash pin). Token minting is
checked against custody's own bound verification (nonce, freshness,
signature, principal). The 20 `oidc_session` test failures are
environmental, not defects: those tests need a root-owned directory chain
(the "coordinated private-root harness") and fail identically before and
after this work. The production browser broker is not on the B5 path.
Threats T-O1–T-O5 (threat model 3.7.0). P2 showed the passphrase, Touch ID and
key touch did not fit one 10 s budget (`HID_OWNER_DEADLINE` with under a second
left for the key). Decision (2026-11-20): the sign-in gets its own 60 s budget
and the 10 s chained Touch ID → YubiKey window opens after it (T-O6, threat
model 3.8.0; FS-703 timing table; AP-04). This also makes a real browser IdP
feasible. Open until P2: the live A4 on real hardware. B5.2 and B5.3 are covered by tests (they need no
physical factor, so they are not P2 steps). B5.2: `a3_unwrap_reveals_nothing_about_a4`
(the A3 key cannot open, and the A3 path cannot unwrap, `Envelope_A4`) and
`service_l2_bulk_set_is_a4_only_and_never_opens_under_a3` (an L2 bulk set is
A4-only: one row under A3 refuses `A4_GRANT_REQUIRED` before any unwrap, two
rows refuse `BULK_REQUIRES_A4` before any prompt, and only an A4 ceremony with
a signed OIDC step-up releases it). B5.3: `software_org_root_inherits_quorum_for_hardware_profiles`
(the ceremony matrix) and `b5_3_real_hardware_org_root_a4_refuses_before_any_factor`
(with real hardware, org-root A4 refuses `QUORUM_POLICY_UNAVAILABLE` before
Touch ID, the YubiKey or OIDC; mutation-checked).

### B6 — Key absent ("airplane-safe")

With the YubiKey unplugged: `A1` model runs and `A2` leases work, and
`Tokenize` routes `C3` to the A3 envelope, `C4` with a grant to A4, and
otherwise erases. No decryption key exists on disk or in RAM. `A3`/`A4`
refuse with the key-absent reason. (R5, R28)

**Exit:** receipts from a run with the key unplugged.

**Status (2026-11-22): key-absent lease and refusal met; Tokenize routing
open.** With the key unplugged, the A2 lease was approved with Touch ID only
and the A3 reveal refused (`FIDO_USB_SELECTION_REVOKED`); receipts in
`docs/releases/track-c-l2-p2-2026-11-22/`.
Fixed on the way: an A2 lease after any A3 operation was refused
`CUSTODY_METADATA_CHANGED` (`4ffba868`). `Tokenize` routing with the key
unplugged is covered in software: `b6_l2_tokenize_routes_by_class_with_the_key_absent`
(C3 to the A3 envelope, C4 with a signed grant to A4, C4 without a grant and
PAN erased, A3 detokenize refused while the key is absent); the CLI has no
tokenize command, so P2 cannot exercise it on hardware. No key in RAM:
`memory_scan::detokenize_leaves_zero_canary_hits_in_writable_memory`.

### B7 — Five models at `L2`

1. Guarded model delivery. `L2` refuses local admission of a guarded model
   (`AUTHENTICATED_DOWNLOAD_REQUIRED`, B0.2). Each model is published by a
   dev seed fleet as an encrypted-transport target (namespace-keyed AEAD,
   FS-702 §4.2), with the signed distribution config, licence policy and a
   jurisdiction shard. The serving fleet downloads it over private QUIC with
   mTLS, building on `enclave-swarm-syncd/tests/quic_download.rs`, which
   already does this on one host with synthetic authorities. CAS gets the
   namespace key lease from custody, and Resolve hands the runner the
   verified artifact. (R22, R23)
2. Deadlines: `L2` ceiling 10 s (FS-701). LLaDA takes 5.9 s; record margins.
   (R24)
3. Refusal matrix and cancellation at `L2`, and the five-model smoke at
   `L2`. (R25)

**Exit:** 5/5 smoke at `L2`, matrix and cancellation passing, footprints
under the ceilings.

### B8 — Installed deployment (parallel after B0; one sudo session)

1. `packaging/macos/build.sh hid` and `install.sh` from current source, with
   local pins: distinct users (UID 701–705), launchd, sandbox profiles,
   `DAEMON_MALLOC_ENV`. The dev Touch ID helper must refuse to package.
   (R18, R19)
2. WL-01 step 4: positive runs of the five models through installed UID 701
   and the real gateway caller. Mutated bytes, companion order, class and
   runtime identity must refuse. (R25)
3. Helper least privilege per YKD-14: per-console paths, socket modes,
   reciprocal kernel peer and code checks. Exact code-hash membership per
   YKD-13. (R18, R19)
4. Then repeat B3–B7 against the installed fleet (physical session P3).

**Exit:** the M7-style qualification on the installed fleet.

### B9 — Beta qualification

`scripts/m7-qualify.sh` extended with an `L2` profile and an installed mode.
One run from a clean worktree, with the receipts and the beta release note in
`docs/releases/`. Every out-of-scope item is listed as an OPEN gate. WL-01
alpha-closure items are bound to exact hashes. (R20, R26, R33)

**Passed 2026-12-03** at `ad70f7a9`, run `m7-20261203T203207Z`:
release note.

### B9.1 — Final end-to-end test (physical session P4)

The last check before publication: the whole beta from a clean machine, as a
new user would run it, on the release-candidate commit. B9 ran on a fleet
that had been installed and enrolled for weeks; this run starts from
nothing.

1. **Gap decisions first.** Each open item in B10.1 is either closed or
   written into the release note as an OPEN gate before this run starts, so
   the run tests what will ship.
2. **Clean slate.** `uninstall.sh --purge-state --remove-accounts`, then a
   fresh worktree at the release-candidate commit with no tracked changes.
   Nothing from earlier installs may be reused except the fixture
   distribution config and the downloaded checkpoints.
3. **Build and install from the README only.** Follow the public README's
   steps word for word (B10.4); any step it is missing is a defect. Then
   `verify-install.sh`: every check passes except the browser (OPEN).
4. **Fresh enrollment (B3).** Touch ID and the YubiKey, then a custody
   restart; the enrollment survives it.
5. **The installed suite.** `PROFILE=L2 INSTALLED=1 scripts/m7-qualify.sh`
   (builds, suites, five-model smoke, installed models, refusals and worker
   identity), then `b8-installed-ceremonies.sh` (B4 and B6, 11 steps).
6. **Lifecycle measurements (B4 item 5, R13).** Screen lock, sleep, logout
   and a reboot, each with a model admitted: record the wipe time, which
   daemons wipe, and what it takes to serve again (A2 or A3). Closes the
   last B4 hardware item.
7. **Uninstall.** `uninstall.sh --purge-state` leaves no daemon, socket,
   pin or state directory behind.

**Run as option A (owner decision 2026-12-03).** A full wipe also deletes
custody's Secure Enclave key, so the wrapped `models` namespace key and the
installed CAS store would have to be rebuilt (re-wrap or republish all five
models). This run therefore reinstalls over kept state: `uninstall.sh`
without `--purge-state`, then steps 3 and 5–6; it skips step 4. The full
wipe, fresh enrollment and model re-key move to the fixture policy rotation
due before 2026-12-17, which forces a re-enrollment anyway.

**Exit:** receipts under `docs/releases/l2-final-e2e-<date>/` bound to the
release-candidate commit and package hashes (R26), with the lifecycle
table. About 3 h unattended (the LLaDA smoke is most of it) and about 75 min
at the console.

**Passed 2026-12-04**: suites and smoke at `b3a00209`, installed steps,
ceremonies (10/10) and lifecycle at `c23fbf58`;
release note. It found
and fixed an intent-helper crash on a peer hang-up (`ab3313ce`) and
uninstall leftovers (`77b66809`). Open from it: logout misses the 1 s wipe
bound (runtime and ZK killed) and recovers only by re-admission; the
fixture renewal can leave a policy under 12 h; no "starting" signal after
boot.

### B10 — Publication

From a qualified beta to a public GitHub repository. Every outward step
(creating the repository, pushing, tagging, posting) waits for the owner's
explicit go-ahead; nothing has been pushed so far.

1. **Gap decisions (before B9.1).** For each item, close it or make it an
   OPEN gate in the release note:

   | Item | Kind | Decision |
   | --- | --- | --- |
   | Stale-MDS refusal and signCount replay on hardware (B4, R8, R9; `tests/hw_yubikey.rs`) | physical, 15 min | pending |
   | Wrong key and B3's PIN device on the installed fleet | physical, needs a second YubiKey | pending |
   | B7 cancellation on the installed fleet | physical, 10 min | pending |
   | Selected deployment targets: console user read once, primary socket (B8.3) | code | pending |
   | Bundled MLX libraries not pinned (YKD-13) | code | pending |
   | Failing `f140_ssm` bounded-timeout test (predates B9) | code | pending |
   | Flaky tests under load (ZK late ack, `startup_lease`, `native_command`) | code | pending |
   | Custodian enrollment not in the installed journal | code | pending |
   | Logout misses the 1 s wipe bound; recovery needs re-admission (B9.1) | code + physical | pending |
   | Fixture renewal keeps a policy with as little as 12 h left and says "renewed" (B9.1) | code | pending |
   | No "starting" signal while the fleet comes up after boot (B9.1) | code | pending |

   Already OPEN and stated in the B9 note: production trust, browser and
   OAuth / A4 IdP, A2 tool routing through the lease, MLX option C, and
   everything in §1 and [L3](L3_ROADMAP.md).
2. **A clean public tree, not this history.** The repository holds about
   58,000 tracked files; 52,886 of them (5.9 GB) are evidence under
   `docs/remediation/`, and about 5,900 files contain a local home path.
   Git history keeps everything ever committed, so the public repository
   starts from one commit of the scrubbed tree (owner decision on what
   evidence to keep, if any).
3. **Scrub and scan.** Remove local paths, usernames and email addresses;
   confirm no fixture private keys or `.enclave-local/` content is
   tracked; run a secrets and PII scan to PASS. Keep the Apache-2.0
   `LICENSE`; check the licences of vendored code and of the five models
   (weights are fetched by pinned scripts, never committed).
4. **Public README and release page.** What L2 is, the hardware it needs
   (Apple silicon, Touch ID, YubiKey 5), that the beta runs on builder-held
   fixture trust, build and install steps (tested by B9.1), and the OPEN
   gates. The release page is the B9 and B9.1 notes in one.
5. **Marketing materials.** An announcement post, a one-page explainer and
   a short demo recording of the A3 reveal. Every claim cites a receipt
   (YKD-15); nothing claims an OPEN gate.
6. **Publish.** Create the repository, push the scrubbed tree, tag the
   beta and attach the release page. Each step on the owner's word.

**Exit:** the scan passes, the owner approves the tree, and the public
repository and its beta release exist.

## 5. Physical sessions

| Session | Covers | Operator does | About |
| --- | --- | --- | --- |
| P1 | B1, B3 | Plug in the key; touch it when asked; Touch ID for enrollment; one PIN-demand refusal if the key is PIN-protected | 15 min |
| P2 | B4, B5, B6 | A3 ceremonies and each refusal (cancel, wrong key, remove mid-ceremony, lock screen); A4 if B5 is ready; unplug for B6 | 25 min |
| P3 | B8.4 | The same on the installed fleet, plus one sudo for install | 30 min |
| P4 | B9.1 | Fresh enrollment, the B4/B6 ceremonies, then lock, sleep, logout and a reboot | 75 min |

Each session is scripted (`track-c-ceremony.sh` L2 modes), prepared and dry
run in simulation first.

## 6. Acceptance per model

A model counts toward the beta when, at `L2`: it admits as a guarded
encrypted target; it serves through the agent runtime within its signed
deadline; its receipt names the real backend and artifact; the refusal matrix
and cancellation pass; its output is revealed only through an `L2` `A3`
ceremony; and the same holds on the installed fleet.

## 7. Risks

| Risk | Response |
| --- | --- |
| No suitable YubiKey (missing `hmac-secret`, PIN-only UV) | B0 inventory first; the matrix needs a key with PRF; refuse rather than weaken |
| Live hardware finds many defects | Expected; batch the fixes; keep each finding in the receipts as Track C did |
| Guarded-model path is large (AEAD targets, lease, distribution config) | B0 measures it first; it runs without hardware in parallel with P1 |
| CAS admission is slow (LLaDA 12 min plaintext) and encryption adds work | Measured in B7: LLaDA 94 min end to end at `L2` (download, then 8 min commit and 1.5 min verify); batching the per-chunk syncs is still the known lever |
| OIDC (A4) depends on failing `oidc_session` code | Time-box B5; A4 stays OPEN rather than claimed |
| Installed fleet exposes UID-boundary faults | Expected; that is why B8 exists |
| macOS allocator behavior | `DAEMON_MALLOC_ENV` is in every plist; footprints recorded in journals |

## 8. Progress log

### B0, 2026-11-19

- **B0.1 L2 software suite.** `scripts/yubikey-profile-tests.py --mode
  software --profile L2` is **BLOCKED** (`STATIC_PREREQUISITES_BLOCKED`):
  its reviewed-source pins cover all of `crates/`, so any change since the
  review blocks it. That is by design, and re-pinning without a review
  would claim one that did not happen (YKD-15), so the pins are unchanged.
  The same acceptance target run directly, `cargo test -p
  enclave-custody-vaultd --features simulation --test
  profile_action_acceptance` at `1156f6c4`: **20 passed, 0 failed**. That
  covers every L1/L2/L3 × A1–A4 cell, `L2` never reads a PIN, `A4`
  inherits OIDC, org-root inherits the quorum, and the `L2` `A2` lease
  bounds. Synthetic factors only.
- **B0.2 Five models at `L2`, simulated custody**
  (`PROFILE=L2 scripts/l1-alpha-smoke.sh`, M7 packages): the fleet starts at
  `L2`. All five refuse at admission with **`AUTHENTICATED_DOWNLOAD_REQUIRED`**:
  CAS (`service.rs` 1239/1250/1274) never admits a guarded model locally at
  `L2`. B7 is therefore an authenticated download, not local admission
  (revised above). Existing L2 transport tests pass: `quic_download` (real
  private QUIC and mTLS issuer, one host) and `l2_swarm`. Two
  `l2l3_transport` tests fail, both `f38_l3_*` (L3, out of scope).
- **B0.3 Real custody at `L2`** (`MCP_ENCLAVE_REAL_CUSTODY=1`, dev fleet):
  starts unenrolled. The only fault is `HID_TRANSPORT_NOT_COMPILED`, which
  B1.1 addresses. Enrollment needs the B2 asset authority (`provisioning.rs`
  arguments) before a credential can be activated.
- **B0.4 Hardware inventory:** asked of the operator. No YubiKey is
  attached now (`ioreg`). Answer: one YubiKey 5C NFC, FIDO2 PIN set.
  It has no built-in UV, so at `L2` it is a user-presence factor only,
  chained to Touch ID (which is the biometric); the code never asks it for
  UV at `L1`/`L2` and never reads its PIN (YKD-01). The open question is
  whether its firmware waives UV for a non-discoverable `makeCredential`
  (`makeCredUvNotRqd`). If not, it demands the PIN and `L2` enrollment is
  refused, not weakened (§7).
- **B0.4 follow-up** (no hardware): that refusal was a raw
  `CTAP2_ERROR 0x36`, short of R7's explicit refusal. Custody now parses
  `clientPin` and `makeCredUvNotRqd`, refuses such a device as
  `FIDO_DEVICE_DEMANDS_PIN` before any touch, maps `0x36` to the same
  code, and the diagnostic reports `l1_l2_enrollable_without_pin`. P1 step
  one answers the question.

### B1.1–B1.2 and B2, 2026-11-19 (no hardware)

- **B1.1** (`67fe5cde`): `pin-local-build.sh` builds the pinned custody with
  `macos-hid` in its own target directory. With no key attached, custody
  reports `NO_FIDO_DEVICE` (it reported `HID_TRANSPORT_NOT_COMPILED` before),
  and an L1 fleet still starts and stops cleanly. Pinned custody cdhash:
  `6ec56c10…`. The operator re-pins before P1.
- **B1.2** (`67fe5cde`): every dev fleet publishes `fido-mds-allowlist.json`
  (the pinned `packaging/fido-mds/yubico.json`, 18,375 bytes) as a TUF
  target, and CAS holds it.
- **B2**: `mcp_enclave::dev_asset`. A real-custody fleet at `L2`+ creates
  policy and inventory issuer keys and passes custody the six asset
  arguments. `vault dev-asset-policy --aaguid …` signs the
  asset-enrollment policy for the key model (basic attestation mode; the
  dev fleet has no enterprise attestation identity), and
  `vault dev-asset-receipt --pending … --receipt-output …` countersigns
  `enrollment-begin` evidence. Both are dev, real-custody, `L2`+ only, and
  verify their output with custody's own checks before writing it. Exit
  met: the fleet starts as `AwaitingEnrollment profile=L2
  simulated_hw=false` and restarts cleanly. Unit tests: 3 passed.

### B7 in progress, 2026-11-19 (simulated hardware)

- **Delivery path built** (`d0ece205`). An `L2` dev fleet runs a dev seed:
  the production QUIC server and capability issuer, with mTLS, the SPIFFE
  shard SAN, a Biscuit capability and enterprise membership of at most
  24 h. At `L2`, `model admit` encrypts the weights to a custody-wrapped
  namespace key, Bao-encodes them and publishes the `encrypted_transport`
  target. CAS then hydrates the target over QUIC. A tiny AR package was
  admitted this way (`HYDRATED`, `effective_profile` L2).
- **Defects found and fixed** (`dbd4e8e1`):
  1. *Lock-order deadlock (pre-existing).* Custody authenticates every
     request by fetching the host config from CAS, and that fetch needs
     CAS State. CAS called custody `unwrap`/`revalidate` while holding
     State, so every guarded `L2` route (Resolve, OpenTarget, Fetch,
     Hydrate, download commit) hung until custody's 30 s IPC timeout
     (`EIO IPC_READ`). Leases are now obtained before State is locked, and
     under State only local checks run. Regression test:
     `guarded_cached_routes_never_call_custody_while_holding_state`.
  2. *Lease lifetime.* The custody `CasKeyLease` lasts at most 60 s. CAS now
     renews it during a download and before publication.
  3. *Client pacing.* The seed enforces the normative per-peer budget: a
     burst of 50 requests, then 10 per second, with one 16 KiB segment per
     request (FEATURE_SWARM_SECURITY_PROFILES §11.8). The client did not
     pace itself, so any transfer over about 800 KiB failed with
     `PEER_RATE_LIMITED`. It now paces itself.
  4. *Licences.* The packager hard-coded Apache-2.0 with no P2P seeding
     for every model. That made all five unseedable at `L2` and mislabelled
     three of them. The correct licences come from the HF model cards:
     V-JEPA 2 and LLaDA are MIT, and the EAGLE-3 head is MIT, so its
     package is Apache-2.0 AND MIT.
- **Open, needs an owner decision:**
  - *D-B7-1, throughput.* One seed at the normative rate delivers about
    160 KiB/s. Expected download times:

    | Model | Time |
    | --- | --- |
    | SmolLM2 | 0.6 h |
    | RWKV-7 | 0.7 h |
    | V-JEPA 2 | 2.2 h |
    | EAGLE-3 | 2.8 h |
    | LLaDA | 9.4 h |

    LLaDA exceeds the 8 h `total_timeout_ms` maximum, so it cannot be
    delivered at `L2` from one seed under the current spec. The options are
    to amend the per-peer budget for enrolled peers, use more than one
    seed, or leave LLaDA open at `L2`.
  - *D-B7-2, factor deviation.* FS-703 §3.5 specifies `L2` model access
    under a namespace-scoped A2 Touch ID lease (15 min) with 0 YubiKeys.
    The implementation makes namespace Unwrap A3 and key provisioning
    (`WrapCasKey`) A4. Combined with the 60 s lease, that means repeated
    key taps per download on real hardware. Custody should move to the
    A2 lease before B9.
  - Simulated custody re-creates its SEP keys each boot, so a namespace
    key does not survive a custody restart under simulation. The dev
    fleet re-provisions per boot epoch. Real custody is unaffected.
- **P1 readiness.** The operator's key is a YubiKey 5 series on firmware
  5.8. It supports `hmac-secret`, has a PIN set and reports
  `makeCredUvNotRqd: true`, so it can enroll at `L2` without the PIN.
  `scripts/track-c-ceremony.sh --l2-enroll` runs P1. An unattended dry run
  of that mode started an enrollment while the key was attached. It timed
  out (`ASSET_SETUP_DEADLINE`) with no touch, so no credential was made.

### B3 met: L2 enrollment on real hardware (P1), 2026-11-20

The operator's YubiKey 5 NFC (firmware 5.8) is enrolled at `L2` under real
custody, and the enrollment survives a restart: UID 703
`L2TokenizeOnlyAirplane profile=L2 simulated_hw=false effective_profile=L2`
before and after. Two Touch ID + key touch pairs, no PIN. Receipts are in
`releases/track-c-l2-enroll-2026-11-20`.
Three defects surfaced and were fixed first:
- MDS allowlist entry for the 5.8 AAGUID, from the signature-verified MDS3
  BLOB (`2886c55f`);
- RSA attestation-chain verification for Yubico's 2024 hierarchy
  (`ffdfd9c7`);
- dev inventory receipt clamped inside its policy (`a0c74a88`).

Operator note: `scripts/pin-local-build.sh` runs as the user and asks for
`sudo` itself. Under `sudo`, the build leaves root-owned files in
`target/` (`54b7b626`). P2 can now run from `/private/tmp/tcl2`.

### B7: L2 delivery speed and resilience, 2026-11-20

- **D-B7-1 decided (owner): more seeds and resumable downloads, budget
  unchanged.** Striping across up to 8 signed seeds (`93a4a879`,
  `c978a8bc`): SmolLM2 took 563 s from the dev fleet's four seeds, against
  34 min from one, then generated at `L2`. A clock-skew race between client
  and seed token buckets was found and fixed (95% pacing margin) on the way.
  Resumable downloads from a retained encrypted prefix (`23b5ce72`).
  Documented in FS-702 §11.8.1, threat model T-D1–T-D7 and the fleet guide
  §3.2 (`a385cc6c`).
- **SmolLM2 end to end at `L2`**: seed → QUIC → CAS hydrate → admit → bind →
  sealed generation (`uid704-turn`, `C3/T3`), on simulated custody.
- **D-B7-2 decided (owner): Option C.** Namespace keys get two envelopes:
  an access envelope (SEP + Touch ID, A2 15-minute lease, 0 YubiKeys) for
  model reads, and the admin envelope (SEP + YubiKey PRF, A4) for
  provisioning, rotation and backup migration. A signed host-config setting
  selects `a2_lease` (default) or the stricter `a3_per_unwrap`. Implemented
  (`f2160087`, `89958799`); spec and docs in FS-703 §4.2 (rev 2.3), FS-702
  §4.2 (rev 1.11), threat model T-N1–T-N5, fleet guide rev 2.8 and ADR-023.
  On the simulated fleet, SmolLM2 and the tiny package admit and run through
  the access envelope. P2 adds the hardware check: one Touch ID per lease, no
  key touch for model reads, reads continue with the key unplugged.

### P2 on real hardware, 2026-11-20 (in progress)

Run with `scripts/track-c-ceremony.sh --l2-p2`; receipts in
`target/track-c-l2-p2-*`, to be copied to `docs/releases/` when complete.

- **Passed:** B5 admit of SmolLM2. The A4 sign-in (passphrase, then Touch ID
  and key touch in a fresh 10 s window) provisioned the namespace key; later
  admits used the Option C access envelope (one Touch ID, no key) and the
  authenticated four-seed download. B4 lease and reveal (Touch ID, then Touch ID
  and key touch; output only in the secure sheet). B4 cancel
  (`TOUCH_ID_CANCELLED`).
- **Defects found and fixed on the way:** CGSession key names; OIDC CAS UID in
  the dev fleet; namespace-key provisioning peer; a P2 fleet left running by a
  replaced exit trap; package licences predating the seeding fix; the dev fleet
  had no enterprise membership authority (`ENTERPRISE_PROOF_REQUIRED`);
  access leases cut at the 10 s ceremony cap (`CAS_KEY_LEASE_REVOKED`);
  paused seeds reported as `BAO_SLICE_CORRUPT` (now `SEEDS_UNAVAILABLE`, with
  an operator FAQ); script pacing for the 3-per-minute prompt limit.
- **Decision (owner, 2026-11-20): follow the spec on key removal.** Unplugging
  the enrolled key revokes custody's USB selection for the life of the
  process (CC-02: removal closes old authorization, no late owner adoption;
  YKD-05 fast reinsertion recovery stays disabled). Recovery is a custody
  restart; the P2 script restarts the fleet and re-admits (one Touch ID)
  after each test that unplugs the key, and runs the wrong-key test on a
  custody started with the other key.
- **Open:** B4 wrong key, key removed mid-ceremony and screen lock on the
  restructured script; B6 key-absent lease refused `CUSTODY_METADATA_CHANGED`
  (cause not yet found; the error now names the site and the differing
  revision fields).

### B7 met on simulated hardware, 2026-11-23

All five models at `L2`: 5/5 smoke, refusal matrix 5/5, cancellation 5/5,
footprints under the ceilings. Receipts:
`releases/l2-b7-five-models-2026-11-23`
(source `85adebd4`).

- **B7.1 (R22, R23).** Each model was published by an 8-seed dev fleet as a
  namespace-keyed encrypted target, downloaded over QUIC with mTLS,
  hydrated into CAS under a custody key lease, then bound and run through
  `uid704-turn` (sealed output).
- **B7.2 (R24).** LLaDA computes in about 6.1 s against the 10 s ceiling.
  Its alpha package declared 20 s, so `L2` uses `target/llada-pack-l2`
  (same weights, 10 s). LLaDA does not fit `L3` (5 s).
- **B7.3 (R25, simulated part).** The refusal matrix and cancellation tests
  take `depot_RUNNER_PROFILE=L2`; both pass on all five real packages.
- **Defects found and fixed on the way:**
  1. *Lease expiry at reply* (`79f9c937`). For models of 1.3 GB and more,
     commit and re-hash outlast the 60 s custody lease, so the release was
     refused and the connection closed with no reason (`IPC_READ` at the
     client). CAS now renews aged leases at release; a refusal before send
     replies with its reason. Wire tests updated in `85adebd4`.
  2. *Late deadline refusal* (`85adebd4`). A deadline above the profile
     ceiling was refused only at bind, after a 95-minute LLaDA hydrate.
     `model admit` now applies the bind's profile checks first.
- **Operator note.** With no YubiKey selected (simulated custody), any USB
  device detaching counts as an authenticator removal and wipes keys
  (CC-02, fail-closed). One smoke attempt was lost this way. Leave USB
  devices untouched during dev-fleet runs.
- **Not shown:** real custody for the model lease (covered separately by
  P2), a multi-host mesh, the installed fleet (B8).

### B8 in progress, 2026-11-23 (installed fixture fleet, real YubiKey)

- **B8.1 installed.** The fixture package installs (UIDs 701–705,
  launchd, sandboxes). Custody reaches the key through the console-session
  relay (`f4247eec`). Fixture custody and enterprise authority are
  provisioned (`f6af5eac`, `91a7b7ca`). Relayed keys bind their USB
  attachment for enrollment (`c63fe96c`). Enrollment on the installed
  fleet: in progress.
- **Defect found (B8.2): installed CAS could never download at `L2`**
  (`b452c26b`). Its sandbox grants UDP bind and inbound only on local
  4433. Every QUIC client endpoint bound `0.0.0.0:0` (`EPERM`), and
  replies to an unconnected socket are refused at receive. The dev fleet
  runs unsandboxed, so B7 could not see this. Clients now use a connected,
  never-bound socket. Proven under `sandbox-exec` with CAS's UDP grants;
  the sandbox is unchanged.
- **B8.2 delivery path built** (`4909f904`). The fixture acts as seed
  operator, issuer and publisher. 8 seeds and the issuer listen on
  loopback :443, the only egress port CAS may use besides its own 4433.
  The seeds run under sudo, since macOS reserves 443 on a specific address
  for root. Steps: `custody-fixture seed-config` (signed into the build),
  `namespace-key` (installed custody wraps it, A4),
  `publish-fixture-models.sh`, `fixture-seeds.sh`, then installed
  `model admit --manifest`, which hydrates through CAS. Not yet run on
  the installed fleet.
- **B8.2 run path** (`68404c15`, `0a2e9895`). On an installed host,
  `model run` goes through the real client gateway (UID 708, code-pinned)
  as the console user: a runtime-owned turn, one generation, and finish.
  `scripts/b8-installed-models.sh` admits and runs all five and keeps the
  receipts. A build defect fixed on the way (`98a79dd6`): the build's
  public-trust scan refused the seed route's `"seed": null` key.
- **B8.2 blocker found, 2026-11-24: no real model can run on an
  installed fleet yet.** All five packages declare native MLX backends,
  and every MLX backend refuses outside a debug build
  (`MLX_DEVELOPMENT_ONLY`). The package is a release build, does not ship
  `enclave-mlx-worker` (built only with `--features mlx-native`), does not
  set `depot_MLX_WORKER` for UID 701, and UID 701's sandbox has no
  `process-exec` for it. Each model would have downloaded, up to 1.5 h for
  LLaDA, and then failed at bind. Publishing and file-based admission now
  refuse these models before any work (`298b9d19`).
  **Decided (owner, 2026-11-24): option B for the fixture** (`9508fbbd`).
  A `fixture-mlx` build opens the gate in fixture L2 builds only. The
  worker ships with `libmlx`/`libmlxc`/`mlx.metallib` copied into the
  root-owned package (never loaded from Homebrew, which the user can
  write), load paths rewritten, re-signed, and the worker pinned. Only the
  worker has `disable-library-validation` (ad-hoc libraries have no Team
  ID); every other daemon keeps full library validation. UID 701's sandbox
  may fork and exec exactly that worker and read its libraries.
  **Production gates (not met):** (1) option C, MLX linked statically into
  the worker, so no library-validation exception; (2) a security review
  and fuzzing of the worker and its protocol; (3) an approved backend per
  class (RD-04), with Core ML as the candidate; (4) the worker's own,
  stricter sandbox and its identity bound into receipts.
- **Installed enrollment done, 2026-11-24.** `enrollment-begin` (Touch
  ID, PIN, key touch over the relay), the fixture receipt and
  `enrollment-activate` succeeded on the installed fleet (`active`).
  `verify-install` section H passed in full.
- **B8.2 blocker found, 2026-11-24: no `A4` on the installed fleet.** The
  namespace key (`WrapCasKey`) is `A4`, and `A4` at `L2` requires an OIDC
  step-up. Installed custody has no OIDC broker configuration or authority
  (`OIDC_BROKER_CONFIG_PROTECTION`), so no `A4` runs and no model can be
  delivered (custody wraps no key for CAS). The dev fleet uses `dev_oidc`,
  which refuses a selected deployment and runs as the dev broker identity.
  **Decided (owner, 2026-11-24): the dev OIDC authority as the fixture
  IdP** (`93bcf51e`). First installed `A4` passed the same day, after
  `d4532cde` (custody, a LaunchDaemon, found no console session).
- **B8.2 delivery passed with the reference models, 2026-11-24.** AR, JEPA
  and diffusion published to the fixture seeds, downloaded and hydrated by
  installed CAS under a custody key lease, admitted, and run through the
  installed gateway as the console user: 3/3. Receipts and the defects
  fixed on the way:
  `releases/l2-b8-installed-reference-2026-11-24`.
  WL-01 step 4 itself still waited on the MLX decision (real checkpoints);
  it passed on 2026-12-01 (next entry).
- **B8.2 / WL-01 step 4 passed with the five real models, 2026-12-01.**
  SmolLM2, RWKV-7, V-JEPA 2, Qwen3 + EAGLE-3 and LLaDA-8B were published to
  the fixture seeds, downloaded at the §11.8 budget (LLaDA's 5.5 GB took
  about 1.3 h), hydrated under A2 custody leases, admitted, and run through
  the installed gateway as the console user, with sealed outputs. The
  refusal script passed 7/7: signed positive control, mutated bytes, class
  flag, class declaration, artifact swap, unknown root and identity swap.
  LLaDA's first generation after bind took 12 s against the 10 s `L2`
  ceiling (`GENERATION_DEADLINE`); warm reruns took 9.9 to 10.0 s wall time
  and passed. With a warm-up pass at load and LLaDA at len 16 (the 10 s
  ceiling kept, owner decision), a clean batch passed 5/5 at 20:38 PST,
  LLaDA's first generation after bind taking 8 s wall. Seven installed-only
  defects were fixed on the way, including the A2 recovery after a sleep or
  lock wipe (owner decision 2026-12-01, `fad4654d`). Companion-order and
  runtime-identity refusals on the real checkpoints are still open.
  `releases/l2-b8-installed-real-models-2026-12-01`.
- **Test suites triaged, 2026-11-24** (unattended).
  - *Fixed (macOS and drift):* custody suite no longer aborts on a failing
    fixture (`ecf7cd38`); accepted fixture sockets inherited `O_NONBLOCK`
    and helper sockets set timeouts after the peer closed (`c404a72b`,
    `d247476a`); three budget tests predated `ce2b7f70`'s 60 s sign-in
    (`d247476a`); the broker admin client lost complete replies to
    macOS's `EINVAL` on a closed peer (`2c447bc0`, a product fix); the
    installer preflight fixture lacked two trust targets (`2649dc18`).
  - *Environmental:* 19 swarm-syncd fence/quota tests need evidence
    directories (`scripts/test-evidence-env.sh`, then all pass); 20
    mcp-enclave `oidc_session` tests need a root-owned directory chain;
    the swarm-syncd revocation scan needs root; the installer preflight
    test reads the host's real bootstrap pin.
  - *Custody, resolved* (custody lib 457/457, debug and release):
    the two capsule tests were written for the capsule read path; under
    L2's default A2 lease reads use the Option C access envelope. The
    capsule tests now state `A3PerUnwrap` and run at L2 and L3; the
    migration/offboarding scenario also runs under the A2 lease, where
    revocation holds (`fcb1ebea`). L1 has no capsules. The "stray byte"
    is the refusal frame since `79f9c937`, never the pending reply
    (`2465fb6f`). The membership tests assert the refusal that wins and
    the hidden state through the test's own view (`e29809cb`). A third
    macOS `EINVAL` case (`e2ad7327`), and the shared IPC request reader
    hardened the same way (`a9a11dca`).
  - *Open, owner decision:* under the A2 lease a key not yet migrated to a
    backup capsule, or with a corrupt capsule, is still readable
    (`namespace_a2_lease_reads_ignore_the_admin_capsule_state` records it;
    no disclosure, only enforcement). Fail closed or keep?
  - *Open:* the broker's lost-reply test (macOS lets a write to a
    read-shut peer succeed); `enclave-core`'s holder-revocation test needs
    root.
  - *Open, decision:* the supervisor's wipe fan-out cannot meet the 1 ms
    hook budget (five verified IPC round trips; 1 to 12 ms measured) and
    two sleep fan-outs were incomplete. Each failed target is now logged
    (`28035d9c`), so the next sleep names it.
- **Gateway route rehearsed** (`a3ab641c`). A dev L2 fleet with a real
  `enclave-client-gateway` process: reference AR, diffusion and JEPA pass
  through the gateway with receipts identical to the direct route. SSM and
  speculative refuse identically on both routes (reference output is not
  text at L2).
- **B8.3 audit, 2026-11-24.** The installed layout already matches YKD-14:
  intent parent root:wheel 0755, the console directory
  console:`_piivault` 2710, both sockets 0660. The checks are reciprocal:
  the helper verifies custody's audit-token code identity (identifier,
  pinned cdhash, team, requirement), and custody verifies the helper and
  relay (console UID, pinned intent build). `verify-install.sh` section H
  now checks all of this on a live install, plus the running helper's
  pinned cdhash (YKD-13) and its measured `phys_footprint` (14 MB, peak
  16 MB). Logout was verified later in B8.3; the fast-user-switch and
  second-account A2 recovery checks moved to [L3](L3_ROADMAP.md)
  (2026-12-03).

## 9. Requirement trace (audit pass 1)

| R | Requirement | Source | Milestone |
| --- | --- | --- | --- |
| R1 | L2 inherits all of L1 (Touch ID on every A3/A4) | FS-703 §4.2 | B4 |
| R2 | Chained ceremony: σ_SEP inside `clientDataHash`, 10.0 s monotonic cap, verified proof tuple | FS-703 §3.4 | B4.1 |
| R3 | CTAP 2.1, `pinUvAuthProtocol=2`, encrypted `prf` | FS-703 §3.3 | B1, B4.1 |
| R4 | Independent A3/A4 tier keys, hybrid envelopes, A3 = C3 only, ≤64 per epoch, single row | FS-703 §4.2(1), YKD-11 | B3.2, B4.2, B5.2 |
| R5 | Tokenize: C3→A3, C4+grant→A4, else erase; no key on disk or in airplane RAM | FS-703 §4.2(2) | B6 |
| R6 | Detokenize reconstructs only the tier key, for `row_count_bound` rows, then zeroes it | FS-703 §4.2(3) | B4.2 |
| R7 | No typed PIN at L1/L2; a PIN demand is an explicit refusal | YKD-01, YKD-09 | B3.3 |
| R8 | MDS age < 72 h for L2 A3/A4, else `CUSTODY_METADATA_STALE` | FS-703 §7.2, YKD-07 | B1.2, B4.4 |
| R9 | AAGUID attestation; sealed monotonic `signCount` | FS-703 §7.2 | B1.3, B3.1, B4.3 |
| R10 | Screen lock wipes sessions and A2 leases | FS-703 §7.2 | B4.5 |
| R11 | 3 prompts per 60 s, cooldown, report-suspicious | FS-703 §7.2 | B4.2 |
| R12 | A4 = A3 + independent OIDC; org-root A4 + quorum | YubiKey tests, YKD-08 | B5 |
| R13 | L2 broad measured lifecycle latitude, recorded | YKD-02, FS-703 §5.2 | B4.5 |
| R14 | D2: helper proof verified by UID 703; missing GUI, cancel, timeout, forged and replayed proof refused | YKD-04 | B3, B4 (Track C tests extended) |
| R15 | Fast reinsertion stays disabled | YKD-05 | §1 out of scope |
| R16 | HID/topology native acceptance; hub depth ≤ 1 | YKD-08, ROADMAP GAP-13 | B1.3 |
| R17 | Separate lifetimes; no cross-ceremony PIN-token reuse | YKD-09 | B4 (lease lifetime) |
| R18 | Exact code-hash membership | YKD-13 | B8 |
| R19 | Helper least privilege, per-console sockets | YKD-14 | B8.3 |
| R20 | Evidence-bound status | YKD-15 | all; B9 |
| R21 | L2 software suite | YubiKey tests | B0.1 |
| R22 | L2 namespace-keyed AEAD, licence and shard fences, authenticated download | FS-702 §4.2 | B7.1 (one seed, loopback); wider mesh out of scope |
| R23 | Guarded model: encrypted target, custody lease, distribution config | `swarm-syncd` service | B7.1 |
| R24 | L2 deadline ceiling 10 s | FS-701 | B7.2 |
| R25 | Installed UID 701 + real gateway; mutations refuse | WL-01 step 4 | B7.3, B8.2 |
| R26 | Alpha closure: tuple inventory, failure matrix, resource evidence, hashes | WL-01 | B9 |
| R27 | Travel downgrade (L3→L2) | FS-703 §7.2.1 | out of scope (L3) |
| R28 | Lost key: L2 continues A1/A2 at once | FS-703 §7.2 | B6 |
| R29 | A2 tool calls through the lease | FS-704 | B4.6 |
| R30 | Touch ID before the key arms; failure aborts | FS-703 §3.4, §7.2 | B3.3, B4.4 |
| R31 | Backup key optional at L2 (mandatory at L3) | FS-703 §7.2 | not required; may enroll in P1 |
| R32 | Physical matrix across key models | ROADMAP GAP-13 | B0.4, B1 (with the keys available) |
| R33 | Zero-PII intent receipts | FS-703 §7.3 | all receipts; B9 |
| R34 | Fresh signed MDS target in the dev fleet | YKD-07 | B1.2 |

## 10. Audit record

**Pass 1, spec adherence (v0 → v1).** Draft v0 had ten milestones and no
spec references. Tracing every L2 obligation in FS-703 (§3.3, §3.4, §4.2,
§5.2, §7.2, §7.2.1, §7.3), the YubiKey test matrix, YKD-01..15, FS-702 §4.2,
the CAS guarded-model code, FS-701 and WL-01 gave 34 requirements (§9).
v0 covered 10 of them only implicitly. Added:
- the factor matrix (§1);
- tier-key rules (R4, R6);
- the exact chained-ceremony construction (R2, R3);
- the PIN refusal (R7), MDS freshness (R8), `signCount` (R9), lock wipe
  (R10), rate caps (R11), A4 OIDC and quorum (R12);
- lifecycle measurement (R13), D2 tests (R14), hub depth (R16);
- installed code identity and helper privilege (R18, R19);
- the guarded-model path (R23) and lease routing (R29).

The L3-only items (R27, mandatory backups, silent presence) and YKD-05 are
named out of scope, not dropped.

**Pass 2, counter-analysis (v1 → v2).** Challenged v1 for order, cost and
over-claiming:
- *Order.* v1 put the installed deployment last. It needs no YubiKey and
  finds UID-boundary faults, so it now starts in parallel after B0 (B8). B0
  now runs the simulated L2 fleet first, so the guarded-model work is sized
  from real refusals.
- *Operator time.* v1 implied a sitting per milestone. Hardware steps are
  now batched into three prepared sessions (§5).
- *Scope trap.* FS-702 `L2` includes multi-host peer seeding, which one Mac
  cannot demonstrate. v1 would have either over-built or over-claimed. v2
  scopes local encrypted admission and the custody lease in, and names the
  mesh as an OPEN gate.
- *Unbounded dependency.* A4 needs an independent OIDC authority on code
  with 20 failing tests. v2 time-boxes B5, with a stated OPEN outcome and no
  silent cut.
- *Duplication.* v1 implied new ceremony scripts. v2 extends the Track C
  scripts and the `dev_envelope.rs` pattern.
- *Over-claiming.* Installed with local pins is not fleet distribution. v2
  keeps Developer ID and MDM (FS-706) OPEN.
- *Hardware assumption.* v1 assumed a PRF-capable key. v2 makes the key
  inventory (B0.4) a gate before P1.

## 11. Next step

B8: WL-01 step 4 passed on the installed fleet (2026-12-01). Done since:
the LLaDA warm-up at bind, the wipe fan-out (option C, verified installed
2026-12-02: sleep and screen-lock wipes complete with no kills), and the
locked-screen and absent-key refusal codes. Next: the rest of B8.2's
refusals: runtime identity is done (the runner checks the MLX worker
against its pin; installed swap test passed 2026-12-02), and companion
order is covered at the runner's check (no beta model has companions; see
the B8.2 release note), so B8.2 is complete (no real
model has companions; needs a published fixture with two). B8.3 code
(YKD-14) is done but not installed: the supervisor reads the console user
per connection (`64989a18`) and wipes when the console leaves a user
(`7fdea062`). Installed and verified 2026-12-02: a logout wipes all five daemons in
under 0.6 s with no kills, after making every daemon launchd `Adaptive`
(`95d90eb8`; as `Background` they were throttled past the bound). B8.4 (2026-12-02): B4 and B6 repeated on the installed fleet, 11/11
including the installed A3 reveal (`58c8c063`) and the lock refusal after
`bdb08e32` (see the B8.2 release note). B3 (enrollment, restart), B5
(A4) and B7 (five models, refusals) already ran installed in B8.1 and
B8.2. Not repeated installed: wrong key (second YubiKey), B3's PIN
device, B7 cancellation. B9 PASSED 2026-12-03 at `ad70f7a9` (one clean run, installed mode; see
`docs/releases/l2-b9-beta-qualification-2026-12-03/README.md` and its OPEN
gates). It found and fixed a lock-before-first-turn quarantine. The
fast-user-switch and A2-recovery checks (they need a second macOS
account) moved to [L3](L3_ROADMAP.md) (owner decision 2026-12-03). B9.1
PASSED 2026-12-04 (see its release note and open findings). Next: the
B10.1 gap decisions (now including the logout wipe bound), then
publication (B10).
