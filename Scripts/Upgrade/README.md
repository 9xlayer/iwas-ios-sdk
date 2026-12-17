# Upgrading the iOS Passpoint integration

## Resume after an app update

1. Restore the authenticated tenant session. Load the same exported App ID and environment. Keep the account scope stable and opaque. Preserve the bundle ID, signing team and Keychain access groups. Keep the device entitlements described in the [device checklist](../../Examples/PasspointDemo/HARDWARE-TEST.md).
2. Build one [provisioner](../../README.md#configure-after-sign-in) per session. Let the tenant backend derive the subject from the authenticated session. Forward the requested purpose, installation public JWK and optional enrollment ID. Keep backend credentials on the server.
3. Call [observeSavedAccess](Restore.swift) on foreground entry. It reads the saved ID locally and observes status using read-only grants. It returns false when the scope has no receipt. Show recovery and explicit setup options in that case. Never issue or install automatically.
4. Cancel observation on pause, sign-out or tenant change. Ignore stale callbacks from a previous session. Show the last verified state as stale on transport failure, or unknown without a previous result. Propagate cancellation. Start a new observation on resume.

```swift
// Inside a throwing task on the main actor.
let found = try await observeSavedAccess(client: provisioner) { snapshot in
    renderStatus(snapshot.network, snapshot.stale)
}
if !found { showRecoveryOptions() }
```

The host supplies the UI callbacks. A status read may reconcile local keys after an authoritative response. A saved receipt alone cannot establish Wi-Fi association or EAP success.

## Decide how to recover

| Observation | Host action |
| --- | --- |
| Issuance response lost | After explicit confirmation, retry `issue()` on the original scope within 24 hours of first submission. The SDK reuses the operation ID and CSR. A fresh grant can be required. |
| Renewal or replacement interrupted | Resume the original method with the same scope and enrollment ID. Refresh status before acting on a pending receipt. At the overlap deadline, wait for the server to resolve promotion or expiry. |
| Missing key, malformed record, expired retry window or ambiguous legacy scope | Preserve the original data. Stop automatic retries. Reauthenticate, obtain fresh step-up and use a separate recovery scope for the same authenticated customer. Never copy a record into a new tenant namespace. |
| User chooses recovery | Page through `recoveryCandidates`. Call `replaceInstallation` only after selection to retain the enrollment and grants. Use `addInstallation` for independent access. Persist the chosen scope for future launches. |
| Revoke accepted | Keep an account-scoped reference to the revoked ID if enforcement is pending. Use the status grant. HTTP 202 alone cannot prove disconnection. |

Handle `PasspointProvisioner.Error.reconciliationRequired` separately from transient Keychain or transport errors. For setup failures inspect `PasspointSetupFailure.underlyingError`. The 0.1.0 preview did not bind the account record to an App ID. An upgrade must leave that legacy record unclaimed.

## Reproduce the offline upgrade check

Use a full Git checkout with the pinned history and a booted disposable iOS Simulator and Xcode with Swift 6.4. Run from the SDK root on macOS. The runner compiles the SDK from Git HEAD and the pinned commits. It uses the local probe files. Uncommitted SDK source edits are excluded.

```sh
bash Scripts/Upgrade/run.sh "$SIMULATOR_UDID"
```

Set SIMULATOR_UDID to a booted simulator identifier. The runner installs three builds under a random bundle ID with a dedicated Simulator Keychain group. It uses the 0.1.0 preview source (`c8bdd4c`), app-scoped pre-renewal source (`948591a`) and HEAD.

Each phase must print PASS. The probe injects a synthetic issuer, loses a response, compares a digest of the operation ID and CSR after upgrade, injects a write failure and verifies recovery. It also checks truncated data and a missing EAP key. The runner uninstalls the temporary app on exit. The final successful phase removes the fixture records and keys. Discard the test simulator after an interrupted run because uninstalling an app can leave Keychain items behind.

This checks storage compatibility across locally built apps. Distribution signing, native Wi-Fi installation, live rotation and physical EAP require separate qualification.

### Status after receipt removal

The sandbox demo keeps the most recently revoked enrollment ID under a key derived from the app ID and opaque account scope. Use the same authenticated account scope after relaunch. A current receipt takes precedence. An identical revoked ID is excluded from renewal and transfer selection. With no receipt, the demo can still query the last revocation through the status monitor. Offline status is stale until verified. A new session never retries a transfer on its own.

This demo pointer contains no grant, session token or private key. It remains in app preferences until replaced or app data is cleared. Use an appropriate protected store and retention policy in a shipping host. The upgrade runner carries a synthetic pointer through the probe builds and verifies account isolation, app isolation and exclusion from action selection.
