# IWAS SDK for iOS

Issue and install one Passpoint profile for Wi-Fi access across your organization's Passpoint-enabled venues.

## Add the package

In Xcode, add the repository using **File > Add Package Dependencies** and add the `IWAS` library to your app target. The package requires iOS 15 or later and a Swift 6.4 or later toolchain.

Add `PasspointConfig.json` to the app target's **Copy Bundle Resources**. The SDK reads it from the app bundle. Missing or invalid configuration throws `PasspointConfiguration.Error`.

```json
{
    "appId": "your-registered-app-id",
    "environment": "sandbox"
}
```

The host app supplies its authenticated backend client through the grant callback, which returns the token string.

[Upgrade an existing integration and run the offline compatibility test](Scripts/Upgrade/README.md)

## Configure after sign-in

Create one provisioner for the signed-in session. Supply a grant callback backed by your app's authenticated backend client. Recreate the provisioner when the account, App ID, or environment changes.

```swift
import IWAS

func makeWiFiClient(
    accountScope: String,
    grantProvider: @escaping PasspointProvisioner.GrantProvider
) throws -> PasspointProvisioner {
    try PasspointProvisioner.configure(
        accountScope: accountScope,
        grantProvider: grantProvider
    )
}
```

- **Grant provider:** Pass the SDK's App ID, environment, purpose, installation public JWK, and enrollment ID when present through your own backend client. Your backend verifies the signed-in customer and selects the IWAS server credential authorized for that App ID and environment. Decode your backend's response and return the IWAS token string.
IWAS applies the tenant access policy during enrollment creation. A venue DENY overrides organization access.

## Install from a button in the foreground

On the signed host target, enable **Hotspot Configuration** and **Keychain Sharing**. Put the app's private Keychain group first, add Apple's Network Extension Keychain group, and set the Info.plist string `IWASNetworkExtensionKeychainGroup` to the same expanded group used by the signature. See the [iPhone runbook](Examples/PasspointDemo/HARDWARE-TEST.md).

```swift
@MainActor
func installWiFi(using client: PasspointProvisioner) async throws -> PasspointSetupResult {
    try await client.setupWiFi()
}
```

The SDK issues or reuses the credential, and asks iOS to apply the profile. iOS presents its consent prompt as needed. Handle `PasspointSetupFailure` by stage and inspect its underlying error. When available, the failure's `enrollmentID` identifies the issued credential for troubleshooting. An applied configuration confirms iOS installation. EAP-TLS authentication requires separate verification on the network.

Retry with the same provisioner configuration after a temporary grant callback or network failure. An issue request with an uncertain outcome can be retried for 24 hours after its first submission. If the SDK reports `reconciliationRequired`, reconcile the enrollment with your backend and use the approved recovery flow.

After revocation, call `try await provisioner.enrollment(enrollmentID: id, afterRevocation: true)` with a backend that supports read-only status grants. A verified `REVOKED` response clears only the matching local issue record and its EAP private key. The installation key remains available for status reads. A later explicit setup requires a fresh issue grant, CSR and idempotency key. The SDK does not poll for revocation, remove a saved Wi-Fi configuration or verify disconnection.

An existing Keychain issue record from an SDK version that used an account and environment without an App ID needs reconciliation. The SDK preserves that record and asks for backend recovery before setup can proceed.

The same profile works at Passpoint-enabled venues in the organization. An active venue `DENY` overrides organization access at that venue. The backend manages exceptions, and the app does not install a second profile when a customer moves to another venue.

[Run the sandbox demo in Xcode](Examples/PasspointDemo/README.md).

## License

Released under the [Apache License 2.0](LICENSE).

## Renew and rotate a credential

Use the original account scope. The host app schedules renewal within 30 days of the active credential's `notAfter`. The backend enforces the window. The grant provider must support a fresh `manage` grant for the installation and enrollment.

```swift
let staged = try await provisioner.renewCredential(enrollmentID: enrollmentID)
let setup = try await provisioner.setupWiFi()
// Refresh after the device has attempted EAP and again on resume.
let status = try await provisioner.enrollment(enrollmentID: enrollmentID)
```

The SDK persists a new Keychain key, CSR and operation ID. Retry the same method after an uncertain response within the 24-hour receipt window. A staged result can be reused until its overlap deadline. Handle `RENEW_NOT_DUE` by deferring renewal and `RECOVERY_REQUIRED` through recovery. On `reconciliationRequired`, read server status before another attempt.

While pending, `issue()` retains the active receipt and foreground `setupWiFi()` selects the staged identity. Native installation requires a physical device with the configured entitlements. An applied or already-associated result does not confirm EAP. The SDK retires the original key only after a matching `PROMOTED` read with the replacement active. A matching `EXPIRED` or `CANCELLED` read discards pending material. Check the installed profile before restoring the original identity. After revocation, read status with `afterRevocation: true` to clear both EAP keys. The installation key remains available for status reads.

## Recovery and account switch

Use a stable account scope per tenant installation. Reopen the provisioner with the same scope after a restart. The tenant backend must derive the subject from the authenticated session and provide fresh step-up evidence for each recovery grant. Never ship tenant secrets in the app.

- Call `recoveryCandidates(cursor:)` to list candidates. Use `nextCursor` for additional pages. Listing uses `recovery_list` and does not select an enrollment.
- After explicit selection, call `replaceInstallation(enrollmentID:)` on a fresh scope. The backend mints `recovery_replace` for the selected ID. The replacement keeps the enrollment and existing grants. Call `setupWiFi()` and refresh enrollment to observe EAP confirmation. The new installation cannot use the predecessor key. A pending replacement blocks initial issue.
- To keep the original installation, use `addInstallation()` with a fresh scope and a `recovery_add` grant.
- For a switch, authenticate the incoming account, obtain confirmation and call `incoming.switchAccount(from: outgoing, enrollmentID: id, confirmed: true)`. Use distinct account scopes within the same app and environment. The incoming provider must mint `account_switch` with recent step-up and verified confirmation. This operation uses the source installation key with a fresh EAP key. A switch revokes the source enrollment.

Retry the same operation, scope and enrollment after an uncertain response. On reconciliation errors, check backend state. Use the read-only status grant for a revoked source. Keychain state alone does not verify a saved Wi-Fi profile.

## Observe the lifecycle

After sign-in, recreate the provisioner with the same environment, app and stable account scope. Call `try await provisioner.savedEnrollmentID()` to read the local receipt ID without issuing grants, installing a profile or replaying a request. A pending replacement with a saved response also qualifies. This ID is for status lookup only. It does not prove installation, credential validity or network access.

If there is no receipt, the SDK returns `nil`. Resume the original operation explicitly after an ambiguous response. A source account locked during a switch requires reconciliation. After revocation, keep the last ID separately in account-scoped storage if enforcement still needs monitoring. Never persist the login token for this purpose.

Create one `PasspointLifecycle` for the signed-in provisioner and enrollment ID. Report the local installation outcome with `installation`. Use `refresh` for a single read and `observe` for a foreground sequence. Each read requests a read-only `status` grant. Configure the tenant backend to allow that grant for the last bound identity after revocation.

Observation reads immediately and polls only while EAP or enforcement is pending, waiting 1, 2, 4, 8 and 16 seconds. Cancel the task or job on pause, logout or account change. Refresh after a mutation and on resume. The monitor keeps the last verified enrollment in memory on failure, marks the snapshot stale and propagates the error. After a cold start, restore the correct account and enrollment ID before reading status. Never replay a mutation to refresh the screen.

Local installation is independent from network state. Check the operation ID for the expected renewal. A revoked enrollment takes precedence over a pending renewal. Show enforcement pending while sessions are closing, enforced only on verified server evidence, and deadline unverified as an operational failure.

## Pull request checks

The SDK workflow tests and builds the demo on pull requests targeting main and pushes to main. Staging regression requires separate credentials and runs outside the default workflow.
