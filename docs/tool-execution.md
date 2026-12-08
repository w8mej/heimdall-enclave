# Configured native tool execution

The runtime's authenticated scoped-plan API uses a separately configured offline
build authority, an immutable artifact snapshot table and a durable ticket host.
See [plan-execution.md](plan-execution.md) for the execution dialect and holder
mode. Each actual call first passes the live Cedar/Biscuit PDP, proof of possession,
hardware policy and QIF/delegation accounting. The transport receives a privately
constructed authorized-call value; it cannot authorize a denied call.

The offline `enclave-tool-build` binary is built only with the explicit
`enclave-tool-host/offline-builder` feature. It compiles validated Wasm using the
matching Wasmtime version, fuel configuration and target architecture, then signs
the resulting module digests, tool targets, row contracts and tools/list. It never
signs a supplied native artifact. Its recipe contains `valid_for_seconds` (1 to
86400) and up to eight tools, each with `server`, `tool_name`, `source`, `tools_list`
and `max_rows`. Output is a fresh private directory containing digest-named native
artifacts and `manifest.json`. Production default builds do not enable the compiler.

Configure the build **public** key independently of the manifest and of the live
ticket issuer. The keys must differ. The runtime accepts either all four options
`--tool-artifact-manifest`, `--tool-build-key-file`, `--tool-artifact-dir` and
`--tool-replay-file`, or a version-one `tool-execution.json` in its existing
`--state-dir`. The latter works with the existing generated launchd arguments:

```json
{
  "v": 1,
  "artifact_manifest": "/trusted/tools/manifest.json",
  "build_key_file": "/trusted/config/tool-build-public.hex",
  "artifact_dir": "/trusted/tools",
  "replay_file": "/private/ifc/tool-replay.redb"
}
```

The stable `--policy-key-file` must be an owned private single-link regular file
containing its hex seed. Public configuration must be root/daemon-owned and not
group/other-writable. Configuration/state ancestry must be root/daemon-controlled;
root/daemon-owned sticky shared ancestors are allowed. Leaf symlinks and special
files are refused without blocking. These checks do not protect against the daemon
UID or an administrator replacing all of its trusted state/configuration.

Provision replay state explicitly once with `enclave-tool-host-state init`, its
absolute database path, the live issuer public key in hex and capacity (1 to
65536). Its parent must already be canonical, owned and private. Normal startup
only reopens the database and its separate issuer provisioning marker. Missing,
corrupt, locked, insecure or mismatched state refuses execution. Deleting the
database cannot silently create a fresh installation under the previous key.
Both artifacts must be preserved across process and host restart. Recovery from
loss of both artifacts requires an operator-controlled issuer rotation/revocation
decision; no hardware rollback-proof storage or power-loss experiment is claimed.

Startup verifies the manifest signature, exact module snapshots and every
tools/list against the runtime MCP lock before any dispatch. Requests provide no
artifact bytes, paths, digests, row-format claims, keys or timestamps. Tickets
bind the actual selected target, exact canonical arguments, row bound and digest;
the host samples UNIX time locally at admission and commits replay consumption
before execution. Failures remain spent. Native execution uses the existing
bounded memory/fuel/stack/instance ABI, and output reenters pinned, scanned,
custody-scrubbed, raising-only heap ingress as opaque MAC-sealed references.

Missing tool configuration retains an unavailable transport; partial or invalid
configuration refuses startup. The policy bootstrap remains deny-all until a
valid policy arrives through the existing authenticated CAS path. Fixture build
keys and policy bundles used by tests do not establish enterprise enrollment,
publisher provenance, installed code signing or a genuine production authority.

The table permits at most 64 MiB resident artifacts and the existing guest limit
is 64 MiB. These are individual bounds, not evidence that a maximum-size workload
fits the runtime's 32 MiB deployed RSS ceiling. Current native fixtures are small;
production memory admission/sizing and installed-daemon acceptance remain distinct
validation requirements. Do not run allocation-exhaustion tests on the personal
runner. Wasmtime advisory maintenance, physical step-up and installed deployment
are separately tracked findings; this path does not certify them.
