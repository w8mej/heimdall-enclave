# YubiKey profile tests

Use one command to prepare or run the software tests for L1, L2 and L3.
Physical Touch ID and YubiKey testing remains **TEST LATER**. These commands
do not open a physical key, request a real PIN, display a biometric prompt,
start installed services or change PF.

From the depot repository:

```sh
python3 -I -B scripts/yubikey-profile-tests.py --mode prepare --profile all --action all
python3 -I -B scripts/yubikey-profile-tests.py --mode software --profile all --action all
```

The command prints the path to its JSON report. Each run creates a fresh
directory under `target/`. Use `--output target/a-new-name` to choose another
repository-local directory; existing outputs are preserved and refused.

To focus on one profile and action:

```sh
python3 -I -B scripts/yubikey-profile-tests.py --mode software --profile L2 --action A3
```

`prepare` reads reviewed source inputs and lists the required factors and
remaining prerequisites. It runs no compiler or tests. `software` checks the
normal production library separately, compiles the fixed software acceptance
target once, lists its exact inventory and executes the selected cases with
their relevant negative checks. The full selection runs 20 tests: 12
profile/action cases and 8 focused security checks. Missing, ignored or
zero-match tests cannot pass.

Software mode uses the existing repository-local Rust tools and warmed offline
caches. On the configured Mac it verifies the original host, user and runner
configuration and acquires the existing worker lock. Run the command directly;
an outer wrapper must not hold that same lock. A busy worker or insufficient
space causes a refusal. Native compilation and software tests do not establish
physical factor acceptance.

| Profile | A1 | A2 | A3 | A4 |
| --- | --- | --- | --- | --- |
| L1 | SEP | SEP + Touch ID or valid scoped lease | SEP + fresh Touch ID | A3 + independent OIDC |
| L2 | SEP | SEP + Touch ID or valid scoped lease | SEP + fresh Touch ID + signed key UP | A3 + independent OIDC |
| L3 | SEP + key presence | SEP + Touch ID or valid scoped lease + key presence | SEP + fresh Touch ID + key presence + signed UP/UV + ZK egress | A3 + independent OIDC |

Organization-root A4 also requires independent quorum for L2/L3. L1 needs no
external key, and L2 A1/A2 need no external key. L1/L2 never ask for a typed
FIDO2 PIN. L3 A3/A4 may use secure entry of the existing PIN when required and
must verify signed UV; PIN-provider success alone is insufficient. L3 A1/A2
presence does not require an assertion or UV. An unsigned selection touch is
not signed UP/UV.

All factors in the acceptance target are synthetic fixtures exercised through
the production ceremony engine and CTAP client/verifier. The suite covers
factor/profile mismatches, PIN policy and cancellation, the original ten-second
deadline, signed-UV/signature failures, inherited OIDC/quorum, egress refusal
and scoped lease boundaries. It does not establish actual workload SEP proof,
native GUI/helper trust, independent IdP/quorum/ZK authority, durable service
restore or complete model/swarm/backend coverage.

Exit 0 means `PREPARED` or the selected software tests passed. Exit 1 means
software/accounting failure; exit 2 means prerequisites are unavailable or
blocked. In every case, the report retains separate physical, live-authority
and installed-startup statuses. `PREPARED` and software `PASS` grant no live
authority and do not qualify a complete profile.

The source-bound delivery and actual verification record
records the tested sources and remaining gaps. Standalone physical diagnostics
have a separate [human procedure](YUBIKEY_PHYSICAL_DIAGNOSTICS.md); they remain
prepared and unrun. Integrated installed startup still needs actual original
owners/current custody assignment, effective root/PF/watchers and Begin,
protected independent inputs, installed identities and the profile's additional
authority and physical acceptance.
