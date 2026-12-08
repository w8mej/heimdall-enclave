# First physical Touch ID and YubiKey observations

Both standalone diagnostics have compiled on the configured Mac. Touch ID's
local signature and public signature fixtures passed. The separate YubiKey
production binary was built with macos-hid only; all ten software fixtures
passed on Linux and macOS. Neither physical operation has run in this delivery.

Use Terminal while physically present at the configured, unlocked Mac console.
Run one command at a time. Both controllers use the existing native worker lock,
verify the exact prepared artifact and reserve one attempt before launch. They
never retry automatically. Keep the printed sanitized receipt after any outcome.

## Touch ID

```sh
/usr/bin/python3 "$RUNNER_TARGET/yubikey-touchid-diagnostic-preparation-attempt3/run-touchid-once.py"
```

Read the intent sheet and touch the Mac's sensor when requested. The actual
production sheet requests fresh biometric authentication and uses a new
nonpermanent Secure Enclave key to sign the fresh prompt. No passcode or software
fallback is provided. The success status is
`FRESH_BIOMETRIC_AND_SEP_SIGNATURE_VERIFIED`; evaluate the sanitized status and
diagnostic exit code together. No signature, public key, wrapped blob or
biometric context is printed.

## YubiKey selection touch

Connect the intended key. Exactly one matching FIDO HID device must be present.
This command uses the expected public YubiKey model AAGUID and rechecks fresh
GetInfo before requesting one selection touch:

```sh
/usr/bin/python3 "$RUNNER_TARGET/yubikey-working-selection2-native-prepare-attempt1/target/native-selection-prepare-attempt1/run-selection-once.py" --perform-selection-once
```

Touch the YubiKey when it requests touch. Success reports
`SELECTION_RESPONSE_ACKNOWLEDGED`. Enumeration can exclusively open matching HID
handles before singleton rejection; protocol writes require exactly one device.
The tool performs INIT/GetInfo and one authenticatorSelection. It requests no
PIN, credential creation, assertion, reset, interface change or other applet
operation. A model AAGUID identifies a model, not an enrolled individual key.

## Outcomes and remaining acceptance

Both inner operations retain their original complete ten-second cap. The outer
controller waits fifteen seconds; an unreaped timeout permits one owned-group
kill and one five-second cleanup wait. A failed, cancelled, interrupted or late
attempt leaves effects or device cancellation partly unknown. Preserve its
receipt and review the outcome before authoring another attempt.

These are separate factor observations. YubiKey selection is unsigned and does
not verify signed UP/UV. Neither diagnostic establishes an integrated Touch ID
to YubiKey custody ceremony, enrolled-asset identity, installed distinct-UID
reciprocal identity, PF/startup readiness, lifecycle bounds or memory erasure.
Full L1/L2/L3 qualification remains OPEN.

Exact source, artifact, command and raw-prefix evidence is retained in the
Touch ID delivery
and YubiKey delivery.
