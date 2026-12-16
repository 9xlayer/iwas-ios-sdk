# Passpoint sandbox demo

This SwiftUI app shows how to reuse one `PasspointProvisioner` for credential issuance, native Passpoint setup, and enrollment reads. It links the local `IWAS` package from the repository root and always uses IWAS sandbox (staging).

## Run in Xcode

1. Open `PasspointDemo.xcodeproj` and select the `PasspointDemo` scheme.
2. Choose an iOS 16 or later simulator to build and launch the UI. For a signed iPhone, assign your development team under **Signing & Capabilities** and use a bundle identifier available to your team.
3. Replace `Resources/PasspointConfig.json` with a sandbox export. Provide `IWAS_DEMO_ACCOUNT_SCOPE` and `IWAS_DEMO_SESSION_TOKEN` in your local Xcode Run scheme environment, then build and run to initialize the session automatically. Keep the token out of shared schemes and version control.
4. On a signed iPhone, select **Install Wi-Fi**, review and confirm setup, then respond to the iOS prompt. If a step fails or you decline the prompt, select **Install Wi-Fi** again. The SDK reuses the issued credential. Use **Refresh status** to read the enrollment from IWAS.
5. Use **Open session without switching** to use a different installation scope without revoking the previous one. A relaunch restores the local Xcode scheme session. To change configuration, edit the JSON file and rebuild the app. The SDK retains its scoped keys and issuance receipt in the Keychain.

## JSON configuration

`Resources/PasspointConfig.json` is included in the demo app's resources. The file uses this format.

```json
{
    "appId": "your-registered-app-id",
    "environment": "sandbox"
}
```

The demo obtains the tenant grant through its authenticated backend client. Configure IWAS_DEMO_GRANT_URL in the local Xcode Run scheme.

The simulator can run the UI and reports that native installation requires a physical iPhone. The app displays the issuance, iOS installation and IWAS enrollment separately. Use the [signed iPhone runbook](HARDWARE-TEST.md) to capture EAP-TLS evidence.

## Connect your backend

Implement an HTTPS endpoint that accepts an authenticated `POST` from the demo. It receives a bearer token issued by your own authentication system. Authenticate the caller, derive the tenant and customer from the session, check that the session can use the requested App ID, and mint the matching short-lived IWAS sandbox grant using the server credential for that App ID. The demo's request format is an example app-to-backend interface.

```json
{
  "appId": "your-registered-app-id",
  "environment": "sandbox",
  "purpose": "manage",
  "enrollmentId": "example-enrollment",
  "installationPublicKey": {
    "kty": "EC",
    "crv": "P-256",
    "x": "<base64url x>",
    "y": "<base64url y>"
  }
}
```

For grant requests the demo omits `enrollmentId` when there is no target. Respond with HTTP 2xx and a JSON body shaped as `{"token":"<IWAS grant>"}`. Keep the tenant server credential on the backend. The demo holds the app bearer token in memory for the session and rejects endpoint redirects.

## Sandbox recovery and credential management

Use a dedicated Sandbox tenant and synthetic customers. The tenant service authenticates the session and binds the customer, app and installation. Keep all server credentials off the device. A scope identifies local SDK state. Entering a scope does not authenticate the customer. Reuse the same scope on retries.

1. **Add installation** requires a fresh installation scope and a recently verified session. Confirm to create an independent enrollment. The app reads status without installing Wi-Fi.
2. **Switch account** uses the incoming customer's session, a distinct account scope and the outgoing installation key. Confirm only after verifying the target. The source loses access on success. Cancel leaves the source unchanged.
3. **Replace installation** uses a fresh local scope for the same signed-in customer. Select a server-provided enrollment, using **Next page** if necessary. Confirm the selection. Expect a pending replacement with the same enrollment ID. For an ambiguous response, repeat using the same scope and selection.
4. **Renew credential** stages a credential for an eligible enrollment. An early request returns `RENEW_NOT_DUE`. After a successful Add, Switch, Replace or Renew, use **Install Wi-Fi** separately and approve the system prompt. Check the expected credential and operation on the server before treating a promotion as verified.
5. **Revoke access** requires confirmation. Check the status after acceptance. A pending or unverified deadline is insufficient evidence of disconnection. If offline, reconnect and use **Refresh status** before retrying. Leave the app open to monitor revocation. Once the revoked receipt is removed, a cold launch needs the merchant's separately retained enrollment reference to keep tracking enforcement.

### Tenant endpoint

The configured HTTPS endpoint accepts the SDK grant purposes `issue`, `manage`, `status`, `recovery_list`, `recovery_add`, `recovery_replace` and `account_switch`. Require fresh server-verified step-up for recovery and switch. Verify the source binding and incoming account confirmation for switch. The app sends the switch request only after confirmation. The tenant backend supplies the validated step-up and confirmation to IWAS.

The same endpoint must handle this separate tenant action. It is never sent to the IWAS grant-minting endpoint.

```json
{"appId":"your-registered-app-id","environment":"sandbox","purpose":"revoke","enrollmentId":"example-enrollment"}
```

Verify the session owns the enrollment and is authorized to revoke it. Call the IWAS enrollment revoke endpoint from the tenant backend with a stable idempotency key for retries of that enrollment. After IWAS accepts, return HTTP 202 with the matching ID.

```json
{"accepted":true,"enrollmentId":"example-enrollment"}
```

A missing acknowledgement or different ID fails the action. Allow read-only status grants for the last bound installation after revoke. The demo uses the authenticated merchant endpoint for this command and never requires an IWAS app secret.

On iOS, fill both fields under **New session** and choose **Open session without switching** for a different recovery scope. Use **Switch account** only for a transfer. The simulator can exercise backend actions. Native installation requires a signed iPhone.
