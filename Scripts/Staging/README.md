# Passpoint staging regression on iOS Simulator

Run this opt-in test from the SDK root on a Mac with Xcode, Node.js 22 or newer and a booted iOS Simulator. Use two distinct dedicated test tenants with Sandbox credentials. Each private JSON file contains the string fields `app` and `key`. Keep the files outside the repository, owned by the current user with mode 0600. The host requires grant minting, entitlement write, recovery, account switch and revocation access.

```sh
xcrun simctl list devices booted
export IWAS_SANDBOX_A="$HOME/.config/iwas/tenant-a-sandbox.json"
export IWAS_SANDBOX_B="$HOME/.config/iwas/tenant-b-sandbox.json"
bash Scripts/Staging/run.sh "$SIMULATOR_UDID"
```

Set `SIMULATOR_UDID` to a booted device ID. The runner builds a temporary copy of the demo with a unique bundle ID. The Mac reads backend credentials and requests grants from staging. The app exchanges requests and short-lived replies through its simulator data container. Use a trusted local machine.

The test creates a random test subject shared across both tenants. It creates two initial enrollments, grants organization access to the test enrollments, revokes A and reissues A once. During pending replacement, the host terminates and relaunches only the temporary app. The checkpoint contains the random account scope. Both enrollment IDs must come from the SDK after restart. The host rejects new issuance and management grants after relaunch and permits status reads and cleanup. It checks the following conditions.

- Keychain-backed issuance, receipt reuse and matching certificate public keys
- Distinct HomeSP and installation keys, matching realms and shared Sandbox EAP trust
- Independent rejection of wrong tenant, installation key and customer subject
- Repeated organization access grants and rejection of cross-tenant writes
- Early renewal rejection with the original credential still active
- Isolation after revocation, replacement of the revoked receipt and final revoked status

The bridge verifies ownership before writing or revoking. On ordinary failures it attempts to revoke all registered enrollments. A hard interruption or failure between issuance and registration can require manual cleanup. The runner uninstalls its own temporary app when it exits. Successful runs print a PASS line and a count of five revoked enrollments.

The test uses synthetic tenant sessions. Native Wi-Fi installation, EAP-TLS, roaming and live enforcement require physical devices. Due-window renewal and simulated promotion are covered by the backend test fixtures.

The probe also exercises Add and a confirmed Switch with synthetic step-up, checks the old subject loses authority, then exercises List and Replace after reissuance. The replacement preserves the enrollment and awaits EAP. The host bridge verifies the superseded installation loses manage access. If cleanup fails, the bridge reports a private temporary JSON file containing outstanding app, enrollment and operation IDs. Retry the corresponding staging revocations with the same operation IDs and remove the file after reconciliation.
