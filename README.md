# IWAS SDK for iOS

Issue and install one Passpoint profile for Wi-Fi access across your organization's Passpoint-enabled venues.

## Add the package

In Xcode, add the repository using **File > Add Package Dependencies** and add the `IWAS` library to your app target. The package requires iOS 15 or later and a Swift 6.4 or later toolchain.

Add `PasspointConfig.json` to the app target's **Copy Bundle Resources**. The SDK reads it from the app bundle. Missing or invalid configuration throws `PasspointConfiguration.Error`.

```json
{
  "environment": "sandbox",
  "grantEndpoint": "https://your-backend.example/passpoint/grant",
  "organizationAccessEndpoint": "https://your-backend.example/passpoint/organization-access"
}
```

Use HTTPS URLs on the same origin. The SDK also reads the `venueAccessEndpoint` key from existing exports. For this setup flow, point that URL to a handler implementing the organization access contract below. `venueID` is optional in older exports and is unused by setup. Keep the signed-in account scope and session token outside the bundled JSON.

## Configure after sign-in

Create one provisioner for the signed-in session. Supply callbacks backed by your app's authenticated backend client. Recreate the provisioner when the account or environment changes.

```swift
import IWAS

func makeWiFiClient(
    accountScope: String,
    grantProvider: @escaping PasspointProvisioner.GrantProvider,
    grantOrganizationAccess: @escaping PasspointProvisioner.OrganizationAccessProvider
) throws -> PasspointProvisioner {
    try PasspointProvisioner.configure(
        accountScope: accountScope,
        organizationAccessProvider: grantOrganizationAccess,
        grantProvider: grantProvider
    )
}
```

- **Grant provider:** Forward the purpose, environment, installation public JWK, and enrollment ID when present. Your tenant backend verifies the current customer, mints an IWAS grant and returns the token. Decode your backend's response and return the token string to the SDK.
- **Organization access provider:** Send the enrollment ID to your tenant backend. The backend authenticates the customer, verifies enrollment ownership and eligibility, and calls IWAS `PUT /api/v1/passpoint/enrollments/{enrollmentId}/organization-access` with its server credential and an empty request body. Return normally only after the backend confirms organization access. Keep the server credential on the backend.
- **Custom JSON:** The callbacks can decode any application-specific schema. For example, extract a grant from `data.access_token`. If the access endpoint returns HTTP 200 with `{"allowed":false}`, throw an authorization error from the callback. The SDK reports `.organizationAccess` and skips native installation. The [demo](Examples/PasspointDemo/README.md) documents a reference schema for both routes.

### Adapt a custom backend response

For a backend that returns `{"data":{"access_token":"..."}}` for a grant and `{"allowed":false}` for an access denial, map its response in the callback:

```swift
import Foundation

enum MerchantWiFiError: Error {
    case accessDenied
}

struct MerchantGrant: Decodable {
    struct Payload: Decodable {
        let accessToken: String

        enum CodingKeys: String, CodingKey {
            case accessToken = "access_token"
        }
    }

    let data: Payload
}

struct MerchantAccess: Decodable {
    let allowed: Bool
}

func decodeGrant(_ body: Data) throws -> String {
    try JSONDecoder().decode(MerchantGrant.self, from: body).data.accessToken
}

func confirmAccess(_ body: Data) throws {
    guard try JSONDecoder().decode(MerchantAccess.self, from: body).allowed else {
        throw MerchantWiFiError.accessDenied
    }
}
```

Call these from your grant and organization-access callbacks after checking HTTP status. If your access response echoes the enrollment ID, verify it matches the request before returning.

## Install from a button in the foreground

On the signed host target, enable **Hotspot Configuration** and **Keychain Sharing**. Put the app's private Keychain group first, add Apple's Network Extension Keychain group, and set the Info.plist string `IWASNetworkExtensionKeychainGroup` to the same expanded group used by the signature. See the [iPhone runbook](Examples/PasspointDemo/HARDWARE-TEST.md).

```swift
@MainActor
func installWiFi(using client: PasspointProvisioner) async throws -> PasspointSetupResult {
    try await client.setupWiFi()
}
```

The SDK issues or reuses the credential, waits for organization access, and asks iOS to apply the profile. iOS presents its consent prompt as needed. Handle `PasspointSetupFailure` by stage and inspect its underlying error. When available, the failure's `enrollmentID` identifies the issued credential for troubleshooting. An applied configuration confirms iOS installation. EAP-TLS authentication requires separate verification on the network.

The same profile works at Passpoint-enabled venues in the organization. An active venue `DENY` overrides organization access at that venue. The backend manages exceptions, and the app does not install a second profile when a customer moves to another venue.

[Run the sandbox demo in Xcode](Examples/PasspointDemo/README.md).

## License

Released under the [Apache License 2.0](LICENSE).
