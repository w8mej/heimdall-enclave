# MDMME Prompt vs Repository Reality Reconciliation Audit

**Date:** 2026-11-06  
**Author:** John Menerick (W8MEJ), AI Systems Security Scientist & Engineer  
**Source Prompt:** `MDMME.md` (SHA-256: `809f057658698b08fc2473684497dcb9a91095c073e7f48091106354cea8975f`, commit `d3972e0`)  
**Scope:** Authoritative reconciliation between `MDMME.md` prompt proposals and the normative reality of the `depot` codebase (FS-701 through FS-705, ADR-006 through ADR-018, `IMPLEMENTATION_LEDGER.md`, and Darwin platform constraints).  
**Precedence Hierarchy (Binding per `README.md §1.2`):**  
`FS-701..705 + ADRs` > `Code & Generators as they exist` > `GapsDeDuped.me / IMPLEMENTATION_LEDGER.md` > `MDMME.md`  
**Status:** **APPROVED & BINDING FOR PHASE 4 IMPLEMENTATION**

---

## 1. Executive Summary & Divergence Metrics

`MDMME.md` specifies an enterprise MDM fleet delivery and orchestration layer for `depot`. While `MDMME.md` accurately captures enterprise deployment patterns (e.g. APNs execution ceilings, MDM adapter structures, GitOps, and SRE resilience objectives), it is a prompt document that contains several divergences from the normative architecture established in Phase 1 through Phase 3.

Per `MDMME.md §Non-Negotiable Ground Rules` ("where a delivery script or tool adapter conflicts with the core feature specifications, the feature specifications are the uncompromised source of truth; all paths, script variables, plist keys and schemas strictly mirror the reality of the depot repository"), reality wins without exception.

### Summary of Divergences:
- **Security Invariants (4):** Network-less isolation of UID 701; single-egress CAS Bao verification vs shell `curl`; model activation contract (TUF host config + 702 `Resolve` vs `SIGHUP`); L3 Mode B signing requirement.
- **macOS / Darwin Reality (5):** `ResidentSetSize` advisory status on Darwin kernels; WindowServer/Aqua biometrics boundary (`_enclaveintent` helper D2); Background Task Management (BTM) tracking; `pf` reference token lifecycle; APFS snapshot entitlement restrictions.
- **Naming & Principal Allocations (3):** CLI binary name (`mcp-enclave` vs `enclavectl`); GID allocations (87xx block vs 701/8701 collisions); LaunchDaemon label naming.
- **File, Directory & IPC Topology (6):** Setgid socket directory permissions (`2750`); path locations for lockfile, TUF host config, and grant keys; mobileconfig payload scope; detached hydration worker mechanism.

Total identified divergences: **18**. All 18 are resolved below under Pre-Decided Calls `D-R1` through `D-R18`.

---

## 2. Master Reconciliation Table

| # | Topic | `MDMME.md` Proposal | Repo Reality (`depot` Baseline) | Precedence Rule | Resolution & Rationale (Binding Contract) | Affected Prompts |
|---|---|---|---|---|---|---|
| 1 | **CLI Name & Surface** | Proposes `enclavectl` alongside `mcp-enclave`. | The operator CLI is `mcp-enclave` (signing identifier `com.enterprise.enclave.ctl`). | Code & Generators > `MDMME.md` | **D-R1:** Canonical CLI contract is `mcp-enclave deploy <verb>`. No `enclavectl` binary is built. `FS-706` documents `mcp-enclave deploy` and notes `enclavectl` as the historical MDMME prompt name. | 1, 2, 6 |
| 2 | **UID 701 Network Isolation** | Claims `UID 701` (`_llmagent`) is loopback-bound (`LLM_GATEWAY_URL=http://127.0.0.1:8443`). | `UID 701` has **zero network access**: UDS only. Seatbelt `adapter.sb` forbids all network operations. Clients reach the mesh via the UID 501 client gateway (`crates/enclave-client-gateway`). | FS-701 §3 + Invariant 1 > `MDMME.md` | **D-R2 (Non-Negotiable):** Keep UID 701 strictly network-less. Developer environment variables (`ENCLAVE_SOCKET`, `ENCLAVE_CLIENT_GATEWAY`) point at the client gateway Unix domain socket. `NO_PROXY=127.0.0.1,::1` is retained as harmless. The `pf` anchor `com.enterprise.llm.isolation` provides defense-in-depth by blocking non-loopback egress for GID 8701. | 1, 2, 3, 6 |
| 3 | **GID Allocations** | Refers to "GID 701 / 8701". | Primary GIDs are strictly 8701–8705 (`ADR-006` amendment). GID 701 is reserved by macOS File Sharing (`com.apple.sharepoint.group.*`). Client groups are 8711–8717; journal read group is 8720. | ADR-006 + Pitfall 2 > `MDMME.md` | Use the 87xx block everywhere. `pf` group rules filter on 8701 (`_llmagent`) and 8702 (`_enclavecas`). `launchd/provision-accounts.sh` provisions primary GIDs 8701–8705 and client GIDs 8711–8720. | 1, 2, 3, 6 |
| 4 | **Socket Directory Modes** | Proposes `0750` directory mode. | Per-server socket directories are `daemon:<client_group> 2750` (`setgid`, `S_ISGID`). Sockets are `0660`. Daemons verify this on bind and fail closed with `IPC_DIR_INSECURE`. | ADR-006 + FS-701 §11 > `MDMME.md` | All adapter documentation and deployment templates specify `daemon:<client_group> 2750` for socket directories and `0660` for sockets. | 1, 2, 6 |
| 5 | **Weight Hydration Pipeline** | Proposes shell `curl -C -` + Bao verification; `models/active` symlink + `clonefile` + `SIGHUP` to UID 701. | Only UID 702 (`enclave-swarm-syncd`) fetches and verifies (Bao streaming, R2/ORAS, Iroh swarm, OHTTP). UID 701 receives **read-only FDs via `SCM_RIGHTS`** (`CasWeights::resolve`). | FS-701 §3, FS-702 §3–§5 > `MDMME.md` | **D-R3 (Non-Negotiable):** Hydration always delegates to UID 702. `core/hydrate_model.sh` calls `mcp-enclave deploy hydrate`, which instructs UID 702. Staged bytes (DMGs) are untrusted until verified by 702. Model activation is the signed TUF host config + 702 `Resolve`. **No `SIGHUP` contract exists or is added.** | 1, 4, 6 |
| 6 | **Resident Set Size Enforcement** | States `HardResourceLimits.ResidentSetSize` (48 MiB) caps runner memory. | macOS Darwin kernels do not enforce `RLIMIT_RSS` / `ResidentSetSize` (see `setrlimit(2)`). Memory SLIs are tracked via `phys_footprint` (`task_info`). | Darwin kernel reality + GAP-38 > `MDMME.md` | **D-R4 (Non-Negotiable):** Plists retain `ResidentSetSize` as advisory metadata since the generator already emits it. Real memory enforcement and alerting come from `phys_footprint` monitoring in `mcp-enclave deploy healthcheck`, osquery queries, and Jamf Extension Attributes. | 1, 2, 6, 7 |
| 7 | **Memory Budget Arithmetic** | Claims flat 48 MiB cap across daemons. | Ceilings in `schemas/enclave.lock.toml` and ADR-006: UID 701: 48 MiB; UID 702: 48 MiB; UID 703: 24 MiB; UID 704: 32 MiB; UID 705: 48 MiB. Steady state budget = 200 MiB; active prompt = 232 MiB. | Lockfile + V21 Check > `MDMME.md` | FS-706 and adapters enforce per-daemon ceilings from `schemas/enclave.lock.toml` rather than a flat 48 MiB number. | 1, 6, 7 |
| 8 | **Profile Floor Mechanism** | Proposes `install.sh --profile L<n>`. | Daemons read their profile floor solely from the signed TUF host config (`enclave-host-config.json`, GAP-20). Plist arguments do not accept `--profile`. | FS-702 + GAP-20 > `MDMME.md` | **D-R5:** `--profile L<n>` selects the *deployment* profile (transport tier, signing mode, adapter configuration, expected host config floor). If host config floor contradicts deploy profile, install fails with `PROFILE_MISMATCH`. | 1, 2, 4 |
| 9 | **Grant Key Storage** | Refers to `/var/db/enclave/grant-key.{sec,pub}`. | Phase 2/3 stores UID 704's private key at `/var/db/enclave/ifc/ifc-policy.key` (or generated via `mcp-enclave launchd grant-key`), and public key in TUF host config. | Phase 2 implementation > `MDMME.md` | Retain actual repo paths: `/var/db/enclave/ifc/ifc-policy.key` and TUF host config. No extraneous `grant-key.*` files created at the root of state dir. | 1, 2 |
| 10 | **Touch ID Intent Helper** | Describes `enclave-intent` minting a token from LaunchAgent. | Built per Phase 2 Design **D2** (ledger §11): `_enclaveintent` helper runs in `gui/$CONSOLE_UID`, serves an authenticated Unix socket at `/var/run/enclave/intent/intent.sock`. | Design D2 + GAP-14 > `MDMME.md` | Document D2 helper semantics exactly. Bootstrap into `gui/$CONSOLE_UID` when a console user is active; defer cleanly if at login window. | 1, 2, 5 |
| 11 | **Code Signing & Attestation** | References Mode A (local cdhash pins) and Mode B (Team ID). | Both modes implemented. Target host lacks Apple Developer Team ID certs. Mode B is statically tested; bare-metal Mode B verification is blocked on a Team ID. | ADR-006 + Ledger §11 > `MDMME.md` | **D-R6 (Non-Negotiable):** Profile L3 strictly requires Mode B. `deploy --profile L3` fails with `L3_REQUIRES_TEAM_ID` on Mode A builds unless development override `depot_L3_ADHOC_DEV=1` is explicitly set (refused in release builds). Bare-metal L3 trust chain is recorded as blocked on Team ID. | 1, 2, 4 |
| 12 | **Packet Filter (`pf`) Anchors** | Proposes hand-crafted `/etc/pf.anchors/*` and manual `/etc/pf.conf` editing. | Rules generated by Rust from single source; installed with `BEGIN/END depot PF RULES` markers; supervisor monitors and restores. | ADR-006 + Code > `MDMME.md` | **D-R12:** `mcp-enclave pf render` generates anchors `com.enterprise.llm.isolation` and `com.enterprise.cas.swarm`. Managed block in `/etc/pf.conf`. Supervisor uses `kqueue` + `SCDynamicStore` to reload anchors in $\le 1000\text{ ms}$ upon VPN flush. | 1, 2, 3 |
| 13 | **LaunchDaemon / Agent Fleet** | Lists 8 jobs including `browser` and `fido`. | Actual daemons: 701 (adapter), 702 (cas), 703 (custody), 704 (ifc), 705 (zk), supervisor, optional fido (706), optional browser (GAP-34), and GUI agent (intent). | `launchd.rs` > `MDMME.md` | Use canonical labels: `com.enterprise.enclave.{supervisor,adapter,cas,custody,ifc,zk,browser,fido,hydrate}` and GUI agent `com.enterprise.enclave.intent`. | 1, 2, 4, 5 |
| 14 | **Configuration Profile (`.mobileconfig`)** | Claims payloads for "system extensions, pf authorization, Notification Center". | No system extension exists in depot; macOS MDM profiles cannot grant BSD `pf` authorization. | Apple MDM Profile Reference > `MDMME.md` | **D-R7:** Restrict `.mobileconfig` payloads to valid Darwin capabilities: `com.apple.servicemanagement` (Background Task Management approval for daemons and agents), `com.apple.notificationsettings` (intent notifications), and `com.apple.TCC.configuration-profile-policy` (ScreenCapture, GAP-34 only). Every payload key cited from Apple docs. | 1, 6 |
| 15 | **APNs Execution Ceiling Mitigation** | Proposes `launchctl submit` or `nohup ... & disown` for detached hydration. | `launchctl submit` is deprecated by Apple; `nohup` lacks lifecycle management and crash recovery. | Apple Darwin launchd guidelines > `MDMME.md` | **D-R8:** Dedicated LaunchDaemon `com.enterprise.enclave.hydrate` manages detached hydration, triggered via `WatchPaths` on `/var/run/enclave/jobs/` or `launchctl kickstart`. Returns exit code 0 to MDM within $< 5\text{ s}$. | 1, 4, 6 |
| 16 | **Bootstrap Script Architecture** | Proposes monolithic `core/bootstrap_enclave.sh` recreating installation steps. | `packaging/macos/install.sh` and `mcp-enclave deploy install` already exist and are verified. | No logic duplication > `MDMME.md` | **D-R9:** `core/bootstrap_enclave.sh` is a thin, idempotent POSIX `sh` entrypoint wrapping `mcp-enclave deploy install`. Pre-built signed `.pkg` distribution is consumed on target workstations; never builds from source. | 1, 2, 6 |
| 17 | **Fleet / osquery Telemetry** | Queries `pf` rules directly from osquery SQL table. | Standard osquery lacks a `pf` tables module; cannot inspect packet filter state directly via SQL. | osquery schema reality > `MDMME.md` | **D-R14:** osquery SQL queries use only pinned schema tables (`processes`, `launchd`, `signature`, `users`, `groups`, `disk_encryption`, `system_info`, `os_version`, `sip_config`). Packet filter state and `phys_footprint` compliance are audited via Fleet scripts running `mcp-enclave deploy healthcheck --json`. | 1, 6 |
| 18 | **Jamf Script Parameters** | Uses arbitrary positional parameters. | Jamf Pro reserves parameters `$1` (mount point), `$2` (computer name), and `$3` (username). | Jamf Pro Administration Guide > `MDMME.md` | **D-R15:** Jamf parameters strictly start at `$4` (Model Manifest URL / Target), `$5` (Profile Tier `L1|L2|L3`), and `$6` (Action `bootstrap|hydrate|healthcheck|purge`). Extension Attributes output `<result>...</result>`. | 1, 6 |

---

## 3. Reconciled Directory Map

The canonical, reconciled system layout for target macOS systems:

```
/opt/enterprise/enclave/
├── bin/                                         # root:wheel 0755
│   ├── mcp-enclave                              # Operator CLI & Supervisor (com.enterprise.enclave.ctl)
│   ├── enclave-model-runnerd                    # UID 701 daemon (loopback UDS only, no network)
│   ├── enclave-swarm-syncd                      # UID 702 daemon (Iroh QUIC / CAS / TUF engine, sole WAN egress)
│   ├── enclave-agent-runtime                    # UID 704 daemon (Cedar + WASI 0.2 runtime)
│   ├── enclave-zk-auditor                       # UID 705 daemon (Plonky3 STARK proof engine)
│   ├── enclave-cdp-browser                      # Optional sandboxed browser helper (GAP-34)
│   ├── enclave-intent                           # GUI Touch ID helper (Aqua user session)
│   └── enclave-fido-emulator                    # Optional UID 706 CTAPHID emulator (dev/testing)
├── sandbox/                                     # root:wheel 0755 (Generated via mcp-enclave launchd render)
│   ├── adapter.sb                               # UID 701 Seatbelt profile
│   ├── cas.sb                                   # UID 702 Seatbelt profile
│   ├── custody.sb                               # UID 703 Seatbelt profile
│   ├── ifc.sb                                   # UID 704 Seatbelt profile
│   ├── zk.sb                                    # UID 705 Seatbelt profile
│   ├── browser.sb                               # Browser Seatbelt profile
│   └── fido.sb                                  # UID 706 Seatbelt profile
├── cas/                                         # _enclavecas:wheel 0750 - Bao BLAKE3 chunk store
│   ├── enclave-host-config.json                 # Signed host configuration (TUF target)
│   └── enclave-policy.cedar.v1.json             # Signed Cedar policy bundle (TUF target)
└── models/                                      # root:wheel 0755 - Read-only verified model projections

/Library/Application Support/EnterpriseEnclave/  # root:wheel 0755
├── EnclaveCustody.app/                          # UID 703 Application Bundle (SEP & Keychain entitlements)
│   └── Contents/MacOS/enclave-custody-vaultd
├── codesign-pins.json                           # root:wheel 0644 (Mode A ad-hoc cdhash pins)
└── fido-mds.json                                # root:wheel 0644 (FIDO2 MDS allowlist)

/Library/LaunchDaemons/                          # root:wheel 0644 (Generated via mcp-enclave launchd render)
├── com.enterprise.enclave.supervisor.plist      # Root supervisor & pf watcher
├── com.enterprise.enclave.adapter.plist         # UID 701 (_llmagent)
├── com.enterprise.enclave.cas.plist             # UID 702 (_enclavecas)
├── com.enterprise.enclave.custody.plist         # UID 703 (_piivault)
├── com.enterprise.enclave.ifc.plist             # UID 704 (_enclaveifc)
├── com.enterprise.enclave.zk.plist              # UID 705 (_enclavezk)
├── com.enterprise.enclave.browser.plist         # Optional browser helper
├── com.enterprise.enclave.fido.plist            # Optional UID 706 emulator
└── com.enterprise.enclave.hydrate.plist         # Detached hydration worker daemon

/Library/LaunchAgents/                           # root:wheel 0644
└── com.enterprise.enclave.intent.plist          # GUI Touch ID helper (bootstrapped to gui/$CONSOLE_UID)

/etc/pf.anchors/                                 # root:wheel 0644 (Generated via mcp-enclave pf render)
├── com.enterprise.llm.isolation                 # Blocks non-loopback egress for GID 8701
└── com.enterprise.cas.swarm                     # Governs LAN swarm ingress/egress for GID 8702

/var/db/enclave/                                 # root:wheel 0700
├── .bootstrapped-at                             # Bootstrap timestamp for audit log scoping
├── ifc/                                         # _enclaveifc:_enclaveifc 0700
│   ├── ifc-policy.key                           # UID 704 custody grant private key
│   └── enclave-mcp-lock.json                    # Signed MCP tool lockfile
├── cas/tuf/                                     # _enclavecas:_enclavecas 0750
│   ├── root.json                                # Trusted TUF root metadata
│   └── repo/                                    # TUF snapshot/timestamp/targets cache
└── zk/                                          # _enclavezk:_enclavezk 0700
    └── zk-strikes.json                          # Strike store for quarantine state

/var/run/enclave/                                # root:wheel 0775
├── adapter/                                     # _llmagent:_enclave_adapter_c 2750 (setgid)
│   └── adapter.sock                             # 0660 Unix domain socket
├── cas/                                         # _enclavecas:_enclave_cas_c 2750 (setgid)
│   └── cas.sock                                 # 0660 Unix domain socket
├── custody/                                     # _piivault:_enclave_custody_c 2750 (setgid)
│   └── custody.sock                             # 0660 Unix domain socket
├── ifc/                                         # _enclaveifc:_enclave_ifc_c 2750 (setgid)
│   └── ifc.sock                                 # 0660 Unix domain socket
├── zk/                                          # _enclavezk:_enclave_zk_c 2750 (setgid)
│   └── zk.sock                                  # 0660 Unix domain socket
├── supervisor/                                  # root:_enclave_sup_c 2750 (setgid)
│   └── supervisor.sock                          # 0660 Unix domain socket
├── intent/                                      # _enclaveintent:_enclave_intent_c 2750 (setgid)
│   └── intent.sock                              # 0660 Unix domain socket
└── jobs/                                        # root:wheel 0775
    ├── hydration.json                           # Ephemeral job token for detached worker
    └── hydration-status.json                    # Status descriptor for MDM/EA polling
```

---

## 4. Reconciled CLI Contract (`mcp-enclave deploy`)

The CLI entrypoint for fleet deployment operations is `mcp-enclave deploy` (implementing **D-R1**).

### 4.1 Subcommand Grammar
```
mcp-enclave deploy <VERB> --profile <L1|L2|L3> [OPTIONS]

VERBS:
  preflight     Evaluate host hardware, memory tier, disk space, and Darwin security primitives
  install       Idempotently provision accounts, file hierarchy, sandboxes, and launchd plists
  verify        Execute full post-install verification and socket health probes
  hydrate       Initiate model weight synchronization via UID 702 content-addressed transport
  healthcheck   Emit real-time fleet health, memory phys_footprint, and pf anchor telemetry
  purge         Tear down daemons, unmount volumes, and optionally wipe state and accounts

OPTIONS:
  --profile <L1|L2|L3>   Target maturity profile (required)
  --json                 Output machine-readable JSON adhering to deploy-result.schema.json
  --dry-run              Report actions without mutating filesystem, accounts, or launchd
  --yes                  Bypass confirmation prompts (required for non-interactive purge)
  --target <MODEL_NAME>  Specify model artifact target for hydration
```

### 4.2 Stable Exit Codes
```
 0  SUCCESS               Operation completed successfully; all exit criteria met
10  PREFLIGHT_FAILED      Hardware, OS version, SIP, or FileVault gates failed
20  INSTALL_FAILED        Account provisioning, filesystem deployment, or launchd bootstrap failed
30  VERIFY_FAILED         Socket connection, code signature, or security invariant verification failed
40  HYDRATION_PENDING     Async transfer dispatched to background worker (MDM APNs detachment)
41  HYDRATION_FAILED      Model weight transfer, Bao verification, or decompression failed
50  UNHEALTHY             Daemon not running, phys_footprint breach, or pf anchor missing
60  PURGE_REFUSED         Purge rejected (e.g. active dependencies, missing --yes confirmation)
64  USAGE_ERROR           Invalid CLI arguments, unknown profile, or missing required flags
```

---

## 5. Non-Negotiable Security Invariants

These four reconciliations represent absolute architectural boundaries that cannot be altered under any circumstances:

1. **UID 701 Network-Less Invariant (`D-R2`):**  
   Under no circumstances will `enclave-model-runnerd` (UID 701) open or listen on TCP sockets. No loopback listener (`127.0.0.1:8443` or any other port) will be bound by UID 701. Communication into the enclave is mediated exclusively via Unix domain sockets through the client gateway (`enclave-client-gateway`). Darwin Packet Filter rules provide defense-in-depth against kernel-level bypasses.
2. **CAS Authority for Model Weights (`D-R3`):**  
   Under no circumstances will shell scripts (`curl`, `wget`) or developer processes download model weights directly into runtime directories. All model bytes flow into `/opt/enterprise/enclave/cas/` via `enclave-swarm-syncd` (UID 702), verified against BLAKE3 Bao Merkle trees and TUF metadata. UID 701 receives access solely via atomic `SCM_RIGHTS` read-only descriptors passed over Unix domain sockets.
3. **Memory Telemetry via `phys_footprint` (`D-R4`):**  
   Darwin's kernel ignores `RLIMIT_RSS`. Any claim that `HardResourceLimits.ResidentSetSize` prevents memory exhaustion on macOS is false. Compliance queries and SRE alerting must monitor `phys_footprint` via the Mach kernel `task_info` API.
4. **Hardware Attestation & Signing Gates (`D-R6`):**  
   Profile L3 mandates Apple Developer ID code signing (Mode B). Local cdhash pins (Mode A) are restricted to development and evaluation. If Profile L3 is deployed on a host without Team ID signatures, it must fail closed with `L3_REQUIRES_TEAM_ID`, unless overridden by the explicit non-release development flag `depot_L3_ADHOC_DEV=1`.

---

## 6. Sign-off

Signed off on behalf of the repository maintainer:

**John Menerick (W8MEJ), AI Systems Security Scientist & Engineer**  
Repository: `depot`  
Commit Baseline: `ecda53d` (Tag: `phase4-start`)
