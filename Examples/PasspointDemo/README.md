# Passpoint sandbox demo

This SwiftUI app shows how to reuse one `PasspointProvisioner` for credential issuance, organization access, native Passpoint setup, and enrollment reads. It links the local `IWAS` package from the repository root and always uses IWAS sandbox (staging).

## Run in Xcode

1. Open `PasspointDemo.xcodeproj` and select the `PasspointDemo` scheme.
2. Choose an iOS 16 or later simulator to build and launch the UI. For a signed iPhone, assign your development team under **Signing & Capabilities** and use a bundle identifier available to your team.
3. Replace `Resources/PasspointConfig.json` with a sandbox export. Provide `IWAS_DEMO_ACCOUNT_SCOPE` and `IWAS_DEMO_SESSION_TOKEN` in your local Xcode Run scheme environment, then build and run. The harness starts the session automatically when both values are present. Keep the token out of shared schemes and version control.
4. On a signed iPhone, select **Install Wi-Fi** and respond to the iOS prompt. If a step fails or you decline the prompt, select **Install Wi-Fi** again. The SDK reuses the issued credential. Use **Refresh status** to read the enrollment from IWAS.
5. Stop the app before changing the account in the local Run scheme. To change configuration, edit the JSON file and rebuild the app. The SDK retains its scoped keys and issuance receipt in the Keychain.

## JSON configuration

`Resources/PasspointConfig.json` is included in the demo app's resources. The file uses this format.

```json
{
    "environment": "sandbox",
    "grantEndpoint": "https://your-backend.example/passpoint/grant",
    "organizationAccessEndpoint": "https://your-backend.example/passpoint/organization-access"
}
```

Both endpoints must use HTTPS and share the same host and port. The demo uses `sandbox`. The SDK accepts the older `venueAccessEndpoint` key when it points to an organization access handler. It loads the resource at launch and calls `PasspointProvisioner.configure(accountScope:grantProvider:)` when local session credentials are available. The demo reports a missing bundle resource immediately. Session credentials stay outside the bundle. The harness accepts an existing session token for provisioning tests. To test sign-in end to end, the host app must acquire that session from the partner backend and provide the authenticated account scope and access token to these callbacks. Setup starts when you select **Install Wi-Fi**.

The simulator can run the UI and reports that native installation requires a physical iPhone. The app displays the issuance, organization access, iOS installation and IWAS enrollment separately. Use the [signed iPhone runbook](HARDWARE-TEST.md) to capture EAP-TLS evidence.

## Connect your backend

Implement an HTTPS endpoint that accepts an authenticated `POST` from the demo. It receives a bearer token issued by your own authentication system. Authenticate the caller, derive the tenant and customer from the session, check authorization, and mint the matching short-lived IWAS sandbox grant on the server. The demo's request format is an example app-to-backend interface.

```json
{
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

The SDK sends `issue`, `manage`, or `status` as the purpose. The demo omits `enrollmentId` for `issue`. Respond with HTTP 2xx and a JSON body shaped as `{"token":"<IWAS grant>"}`. Keep the tenant server credential on the backend. The demo holds the app bearer token in memory for the session and rejects endpoint redirects.

## Organization access endpoint

The app sends an authenticated POST with `{"enrollmentId":"example-enrollment"}` to the configured endpoint. Verify the enrollment and the signed-in customer's eligibility, then call IWAS `PUT /api/v1/passpoint/enrollments/{enrollmentId}/organization-access` from the tenant backend. After IWAS accepts the grant, return HTTP 200 and:

```json
{
  "enrollmentId": "example-enrollment",
  "scope": "ORGANIZATION",
  "status": "GRANTED"
}
```

The demo verifies the enrollment, scope, and status. Failed grants stop setup before native installation. Your app can map its own response structure with the callbacks described in the [SDK integration guide](../../README.md).
