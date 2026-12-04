# IWAS SDK for iOS

Use `IWAS` to issue a Passpoint profile and its EAP-TLS credential from your iOS app.

## 1. Add the package

In Xcode, select **File > Add Package Dependencies** and add the package checkout using **Add Local**. If using a hosted release, enter its repository URL and select the release version. Add the `IWAS` library to your app target. The package requires iOS 15 or later and a Swift 6.4 or later toolchain.

## Configure from a JSON file

Export `PasspointConfig.json` from IWAS and add it to your app target's **Copy Bundle Resources**. IWAS reads it from `Bundle.main`; apps do not need to implement file loading or JSON decoding.

```json
{
    "environment": "sandbox",
    "grantEndpoint": "https://your-backend.example/passpoint/grant",
    "venueAccessEndpoint": "https://your-backend.example/passpoint/access",
    "venueID": "123"
}
```

After sign-in, create an account-scoped client using the bundled configuration and the authenticated customer’s stable opaque scope.

```swift
let client = try PasspointProvisioner.configure(accountScope: accountScope) { request in
    try await fetchGrantFromBackend(request)
}
```

The grant provider is your app's existing authenticated backend integration. Configuration does not request a grant, create device keys, or issue a credential. Those actions start when you call `issue()`. Keep the returned client in your authenticated app session.

Use `try PasspointConfiguration.load()` when your backend integration needs the configured endpoints or venue ID. To load a different resource, pass `bundle:` and `resourceName:` (without the `.json` extension) to either API. SDK validation reports missing resources, invalid JSON, unsupported environments, empty fields, invalid HTTPS endpoints, and mismatched backend origins. Error messages do not include configuration values.

The `venueID` field is optional. When it is absent, select the venue at runtime before requesting venue access. Keep customer account scopes and session tokens in your authenticated app session, and keep tenant server credentials on your backend. The SDK accepts `sandbox` and `production`. The demo uses sandbox.

## 2. Create the client after sign-in

Create a `PasspointProvisioner` in your sign-in success handler. Keep that instance in your authenticated app session and pass it to any screen that needs Wi-Fi access. Create a new instance when the account or environment changes. The SDK methods below are instance methods.

```swift
import Foundation
import IWAS
import SwiftUI

// Call this from your app's sign-in success handler.
// Keep the returned client in the app session and pass it to WiFiAccessView.
func makePasspointClient(
    accountScope: String,
    fetchGrantFromBackend: @escaping PasspointProvisioner.GrantProvider
) throws -> PasspointProvisioner {
    try PasspointProvisioner(
        environment: .sandbox,
        accountScope: accountScope,
        grantProvider: fetchGrantFromBackend
    )
}
```

Use a stable, opaque `accountScope` unique to the tenant and customer. Choose `.sandbox` for staging or `.production` for live IWAS. In `fetchGrantFromBackend`, call your backend with the signed-in user's session and forward the grant request. Your backend validates the session, mints the IWAS grant, and returns the token string.

## 3. Call the client from your Wi-Fi screen

Pass the session's client into the view. Call `client.issue()` when the user taps **Set Up Wi-Fi**. Send the returned enrollment ID to your backend to authorize the venue. Call `client.enrollment(enrollmentID:)` from **Refresh Status** using the same client and ID.

```swift
struct WiFiAccessView: View {
    let client: PasspointProvisioner
    let authorizeVenueAccess: (String) async throws -> VenueAccessResponse

    @State private var issuance: Passpoint.Issuance?
    @State private var message = ""
    @State private var busy = false

    var body: some View {
        VStack {
            Button("Set Up Wi-Fi") {
                run {
                    let issued = try await client.issue()
                    issuance = issued
                    message = "Profile issued for \(issued.profile.homeSp)"
                    let access = try await authorizeVenueAccess(issued.enrollmentId)
                    message = "Wi-Fi access for \(access.venueId): \(access.status.rawValue)"
                }
            }

            Button("Refresh Status") {
                guard let issuance else { return }
                run {
                    let enrollment = try await client.enrollment(
                        enrollmentID: issuance.enrollmentId
                    )
                    message = "Enrollment: \(enrollment.state.rawValue)"
                }
            }
            .disabled(issuance == nil)

            Text(message)
        }
        .disabled(busy)
    }

    private func run(_ operation: @escaping @MainActor () async throws -> Void) {
        busy = true
        Task { @MainActor in
            defer { busy = false }
            do {
                try await operation()
            } catch {
                message = "The Wi-Fi request failed."
            }
        }
    }
}
```

### Implement `authorizeVenueAccess` in your app

`authorizeVenueAccess` is the closure your app passes to `WiFiAccessView`. Define a route on your backend, for example `POST /wifi/venue-access`, then pass its full HTTPS URL as `venueAccessEndpoint`. The following code wires the closure to that route and sends the selected venue ID together with the enrollment ID returned by `client.issue()`.

```swift
struct VenueAccessResponse: Decodable {
    enum Status: String, Decodable {
        case granted = "GRANTED"
    }

    let enrollmentId: String
    let venueId: String
    let status: Status
}

@MainActor
func makeWiFiAccessView(
    client: PasspointProvisioner,
    selectedVenueID: String,
    venueAccessEndpoint: URL,
    authenticatedSession: URLSession,
    fetchAppSessionToken: @escaping () async throws -> String
) -> WiFiAccessView {
    WiFiAccessView(client: client) { enrollmentID in
        try await requestVenueAccess(
            endpoint: venueAccessEndpoint,
            session: authenticatedSession,
            sessionToken: try await fetchAppSessionToken(),
            venueID: selectedVenueID,
            enrollmentID: enrollmentID
        )
    }
}

private func requestVenueAccess(
    endpoint: URL,
    session: URLSession,
    sessionToken: String,
    venueID: String,
    enrollmentID: String
) async throws -> VenueAccessResponse {
    guard endpoint.scheme?.lowercased() == "https" else {
        throw URLError(.unsupportedURL)
    }

    var request = URLRequest(url: endpoint)
    request.httpMethod = "POST"
    request.setValue("Bearer \(sessionToken)", forHTTPHeaderField: "Authorization")
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.httpBody = try JSONEncoder().encode([
        "venueId": venueID,
        "enrollmentId": enrollmentID
    ])

    let (data, response) = try await session.data(for: request)
    guard let response = response as? HTTPURLResponse,
          (200..<300).contains(response.statusCode) else {
        throw URLError(.badServerResponse)
    }

    let access = try JSONDecoder().decode(VenueAccessResponse.self, from: data)
    guard access.enrollmentId == enrollmentID, access.venueId == venueID else {
        throw URLError(.badServerResponse)
    }
    return access
}
```

Call `makeWiFiAccessView` when navigating to the selected venue's Wi-Fi screen. Supply your app's current session token provider and a URL session configured for your backend. Use the route's final HTTPS URL and reject redirects for requests that carry the session token.

Your backend route should:

1. Authenticate the app user and verify they can use the enrollment and venue in their tenant.
2. Call IWAS `PUT /api/v1/passpoint/enrollments/{enrollmentId}/entitlements/{venueId}` using the tenant server credential and an `Idempotency-Key`. Send `{"venueId":"<selected venue ID>","decision":"ALLOW"}`.
3. After IWAS accepts the entitlement, return HTTP `200` with the JSON below. Return a non-2xx response if authorization or the entitlement write fails. Keep the IWAS server credential on the backend.

```json
{
  "enrollmentId": "enrollment-123",
  "venueId": "venue-456",
  "status": "GRANTED"
}
```

`GRANTED` is an example status defined by your app backend for the venue entitlement. The SDK receives no callback from this route. Call `client.enrollment(enrollmentID:)` separately to read IWAS enrollment status. The enrollment status describes the credential lifecycle, while the backend response confirms permission for the selected venue.

The issuance result contains `profile`, `credential`, and `enrollmentId`. The SDK creates the device keys and signs the CSR.

After a lost response, retry `issue()` with the same account scope. The SDK reuses the original issuance intent. If it returns `reconciliationRequired`, ask your backend to reconcile the original enrollment.

## Adapt an existing backend

The [demo](Examples/PasspointDemo/README.md#connect-your-backend) defines a reference JSON format. When your backend returns different JSON, decode it in your app and adapt the result to the two Swift callbacks. `PasspointConfig.json` can supply endpoint URLs. Your app's authenticated HTTP client owns the request and response mapping.

For example, suppose the grant route returns `{"data":{"access_token":"..."}}` and the venue route returns `{"allowed":false}` on a business denial, even with HTTP 200.

```swift
enum MerchantPasspointError: Error {
    case httpStatus(Int)
    case missingGrant
    case venueAccessDenied
}

private struct MerchantGrantResponse: Decodable {
    struct Payload: Decodable {
        let accessToken: String

        enum CodingKeys: String, CodingKey {
            case accessToken = "access_token"
        }
    }

    let data: Payload
}

private struct MerchantVenueResponse: Decodable {
    let allowed: Bool
}

func makeMerchantProvisioner(
    accountScope: String,
    requestGrant: @escaping @Sendable (PasspointProvisioner.GrantRequest) async throws
        -> (Data, HTTPURLResponse)
) throws -> PasspointProvisioner {
    try PasspointProvisioner.configure(accountScope: accountScope) { request in
        let (body, response) = try await requestGrant(request)
        guard (200..<300).contains(response.statusCode) else {
            throw MerchantPasspointError.httpStatus(response.statusCode)
        }
        let grant = try JSONDecoder().decode(MerchantGrantResponse.self, from: body).data.accessToken
        guard !grant.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw MerchantPasspointError.missingGrant
        }
        return grant
    }
}

@MainActor
func setupMerchantWiFi(
    using client: PasspointProvisioner,
    venueID: String,
    requestVenueAccess: (String, String) async throws -> (Data, HTTPURLResponse)
) async throws -> PasspointSetupResult {
    try await client.setupWiFi(venueID: venueID) { enrollmentID, venueID in
        let (body, response) = try await requestVenueAccess(enrollmentID, venueID)
        guard (200..<300).contains(response.statusCode) else {
            throw MerchantPasspointError.httpStatus(response.statusCode)
        }
        let decision = try JSONDecoder().decode(MerchantVenueResponse.self, from: body)
        guard decision.allowed else {
            throw MerchantPasspointError.venueAccessDenied
        }
    }
}
```

Implement `requestGrant` and `requestVenueAccess` with your authenticated backend client. The grant request supplies the public JWK, purpose, environment, and enrollment ID when present. Send both IDs in the venue request and verify echoed IDs if your backend returns them. Return normally from the venue callback only after the backend confirms access for that enrollment and venue. For HTTP 200 with `allowed: false`, `setupWiFi` throws `PasspointSetupFailure` at `.venueAccess` with `MerchantPasspointError.venueAccessDenied` as the underlying error. The SDK skips iOS installation.

## Install Passpoint on iPhone

Enable **Hotspot Configuration** and **Keychain Sharing** for your signed app target. Include `$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)` as the default group and add the Network Extension group, for example `$(AppIdentifierPrefix)com.apple.networkextensionsharing`. Set the Info.plist string `IWASNetworkExtensionKeychainGroup` to the same fully expanded Network Extension group used by your signature. See the [sample entitlements](Examples/PasspointDemo/PasspointDemo.entitlements) and [iPhone runbook](Examples/PasspointDemo/HARDWARE-TEST.md).

From a button action in your foreground app, call `setupWiFi` on the same provisioner used throughout the authenticated session. The callback is your app's authenticated venue access call and completes after the backend confirms access.

```swift
@MainActor
func installWiFi(
    using client: PasspointProvisioner,
    venueID: String,
    authorizeVenueAccess: (String, String) async throws -> Void
) async throws -> PasspointSetupResult {
    try await client.setupWiFi(
        venueID: venueID,
        authorizeVenueAccess: authorizeVenueAccess
    )
}
```

iOS presents the consent prompt as part of applying the configuration. Catch `PasspointSetupFailure` and inspect `stage` and `underlyingError`. For example, `stage == .installation` with an underlying `PasspointSetupError.userDenied` lets the user try again. A missing config file throws `PasspointConfiguration.Error.missingResource` before the provisioner starts. `result.configuration == .applied` reports an applied configuration. `.alreadyAssociated` reports the OS outcome without verifying which credential was used. Confirm EAP-TLS separately. The native flow requires a physical iPhone and a credential issued using the signed app's Network Extension group. A credential issued before enabling the group may require backend recovery and re-enrollment.

[Run the sandbox demo in Xcode](Examples/PasspointDemo/README.md).
