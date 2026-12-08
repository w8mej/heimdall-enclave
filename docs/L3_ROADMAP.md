# L3 roadmap

Status: **SEED, 2026-12-03.** Not yet planned. Successor to
[`L2_BETA_ROADMAP.md`](L2_BETA_ROADMAP.md), whose beta qualified in B9.
This file collects the work moved to `L3` so nothing is dropped; the full
plan comes later. Where it and a specification differ, the specification
wins (YKD-15).

## Carried from L2 scope (L2 roadmap §1)

- The F-015 travel-downgrade token (`L3`→`L2`, R27, FS-703 §7.2.1).
- Mandatory backup keys (R31, FS-703 §7.2).
- Silent presence.

## Moved from the L2 beta (owner decision, 2026-12-03)

The two checks that need a second macOS account (YKD-14, R19). Both were
deferred to just before the L2 final end-to-end test; they now run in L3.

1. **Fast user switch.** With the fleet installed and a model admitted,
   switch to a second account and back. Expect the helper and relay to
   follow the console user (per-console sockets), nothing from the first
   session to serve the second, and a clean wipe or hold on return.
2. **A2 recovery by another user's Touch ID.** After a wipe that is
   A2-recoverable, attempt the recovery from the second account. Custody
   verifies Touch ID against the enrolled `.biometryCurrentSet` SEP key, so
   another user's fingerprints must not recover it; expect a refusal.

Already verified in L2 (B8.3): logout, which drops the relay and needs an
A3 ceremony for model access afterwards.
