# Passpoint sandbox demo

This SwiftUI app shows how to reuse one `PasspointProvisioner` for credential issuance, native Passpoint setup, and enrollment reads. It links the local `IWAS` package from the repository root and always uses IWAS sandbox (staging).

## Run in Xcode

1. Open `PasspointDemo.xcodeproj` and select the `PasspointDemo` scheme.
2. Choose an iOS 16 or later simulator to build and launch the UI. For a signed iPhone, assign your development team under **Signing & Capabilities** and use a bundle identifier available to your team.
3. Replace `Resources/PasspointConfig.json` with a sandbox export. Provide `IWAS_DEMO_ACCOUNT_SCOPE` and `IWAS_DEMO_SESSION_TOKEN` in your local Xcode Run scheme environment, then build and run to initialize the session automatically. Keep the token out of shared schemes and version control.
4. On a signed iPhone, select **Install Wi-Fi**, review and confirm setup, then respond to the iOS prompt. If a step fails or you decline the prompt, select **Install Wi-Fi** again. The SDK reuses the issued credential. Use **Refresh status** to read the enrollment from IWAS.
5. Relaunch with the new session values when changing accounts. To change configuration, edit the JSON file and rebuild the app. The SDK retains its scoped keys and issuance receipt in the Keychain.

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

The SDK sends `issue`, `manage`, or `status` as the purpose. The demo omits `enrollmentId` for `issue`. Respond with HTTP 2xx and a JSON body shaped as `{"token":"<IWAS grant>"}`. Keep the tenant server credential on the backend. The demo holds the app bearer token in memory for the session and rejects endpoint redirects.
