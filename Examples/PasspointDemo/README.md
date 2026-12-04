# Passpoint sandbox demo

This SwiftUI app shows how to reuse one `PasspointProvisioner` for first credential issuance, venue access, and enrollment reads. It links the local `IWAS` package from the repository root and always uses IWAS sandbox (staging).

## Run in Xcode

1. Open `PasspointDemo.xcodeproj` and select the `PasspointDemo` scheme.
2. Choose an iOS 16 or later simulator to build and launch the UI. For a signed iPhone, assign your development team under **Signing & Capabilities** and use a bundle identifier available to your team.
3. Enter your HTTPS grant and venue access endpoints on the same origin, the IWAS venue ID, a stable opaque account scope, and a short-lived bearer token from your app's authenticated session. Select **Start session**.
4. Select **Issue credential and request access**. The demo sends the new enrollment ID and the selected venue ID to your backend. If that request fails, select **Retry venue access** to reuse the issued enrollment. Use **Refresh status** to read the enrollment from IWAS. Enable **Read after revocation** only for a known revoked enrollment.
5. Select **End session** before changing accounts. The SDK retains its scoped keys and issuance receipt in the Keychain.

The simulator build checks integration with the package. Use a signed device to exercise device Keychain behavior. The result section shows credential issuance, the backend venue access result, and the latest IWAS enrollment read separately. Native profile installation and physical EAP-TLS verification are pending.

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

## Venue access endpoint

The demo sends your app session bearer token and this JSON to the configured HTTPS venue access endpoint:

```json
{
  "enrollmentId": "example-enrollment",
  "venueId": "example-venue"
}
```

Authorize the authenticated customer for the enrollment and venue. Your backend then writes the IWAS entitlement as described in the [SDK integration guide](../../README.md). After IWAS accepts the entitlement, respond with HTTP 200 and:

```json
{
  "enrollmentId": "example-enrollment",
  "venueId": "example-venue",
  "status": "GRANTED"
}
```

The demo verifies that the response identifies the requested enrollment and venue. Respond with non-2xx when the request fails. Make repeated requests for the same enrollment and venue safe to retry. A successful response confirms the venue entitlement.
