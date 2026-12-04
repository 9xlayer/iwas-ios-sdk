# IWAS SDK for iOS

Use `IWAS` to issue a Passpoint profile and its EAP-TLS credential from your iOS app.

## 1. Add the package

In Xcode, select **File > Add Package Dependencies** and add the package checkout using **Add Local**. If using a hosted release, enter its repository URL and select the release version. Add the `IWAS` library to your app target. The package requires iOS 15 or later and a Swift 6.4 or later toolchain.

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

**Issuance and installation are separate.** This version returns the profile and credential. Installing the profile into iOS Wi-Fi settings is pending.

[Run the sandbox demo in Xcode](Examples/PasspointDemo/README.md).

## License

Released under the [Apache License 2.0](LICENSE).
