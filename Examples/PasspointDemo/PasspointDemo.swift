import Foundation
import IWAS
import SwiftUI

@main
struct PasspointDemoApp: App {
    var body: some Scene {
        WindowGroup { DemoView() }
    }
}

private struct DemoView: View {
    @State private var grantEndpoint = ""
    @State private var venueAccessEndpoint = ""
    @State private var venueID = ""
    @State private var accountScope = ""
    @State private var loginToken = ""
    @State private var session: PasspointProvisioner?
    @State private var backend: DemoBackend?
    @State private var issuedHomeSP: String?
    @State private var venueAccessStatus = "Not requested"
    @State private var enrollmentStatus = "Not checked"
    @State private var enrollmentID: String?
    @State private var message = ""
    @State private var busy = false
    @State private var afterRevocation = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Sandbox session") {
                    TextField("HTTPS grant endpoint", text: $grantEndpoint)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("HTTPS venue access endpoint", text: $venueAccessEndpoint)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("IWAS venue ID", text: $venueID)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Opaque account scope", text: $accountScope)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("App session bearer token", text: $loginToken)
                        .textInputAutocapitalization(.never)
                    Button("Start session", action: startSession)
                }
                .disabled(session != nil)

                if let session, let backend {
                    Section("Enrollment") {
                        Button("Issue credential and request access") {
                            run {
                                let receipt = try await session.issue()
                                enrollmentID = receipt.enrollmentId
                                issuedHomeSP = receipt.profile.homeSp
                                try await requestVenueAccess(backend, enrollmentID: receipt.enrollmentId)
                            }
                        }
                        .disabled(enrollmentID != nil)
                        Button("Retry venue access") {
                            guard let enrollmentID else { return }
                            run { try await requestVenueAccess(backend, enrollmentID: enrollmentID) }
                        }
                        .disabled(enrollmentID == nil || venueAccessStatus == "GRANTED")
                        Toggle("Read after revocation", isOn: $afterRevocation)
                        Button("Refresh status") {
                            guard let enrollmentID else { return }
                            let revoked = afterRevocation
                            run {
                                enrollmentStatus = "Checking…"
                                do {
                                    let enrollment = try await session.enrollment(
                                        enrollmentID: enrollmentID, afterRevocation: revoked
                                    )
                                    enrollmentStatus = enrollment.state.rawValue
                                } catch {
                                    enrollmentStatus = "Check failed"
                                    throw error
                                }
                            }
                        }
                        .disabled(enrollmentID == nil)
                        if let enrollmentID {
                            Text("Enrollment ID: \(enrollmentID)")
                                .textSelection(.enabled)
                        }
                        Button("End session", role: .destructive) {
                            self.session = nil
                            self.backend = nil
                            enrollmentID = nil
                            issuedHomeSP = nil
                            venueAccessStatus = "Not requested"
                            enrollmentStatus = "Not checked"
                            afterRevocation = false
                            message = ""
                        }
                    }
                    .disabled(busy)
                }

                Section("Result") {
                    if busy { ProgressView() }
                    if !message.isEmpty { Text(message) }
                    Text(issuedHomeSP.map { "Issuance: issued for \($0)" } ?? "Issuance: not started")
                    Text("Venue access (\(venueID)): \(venueAccessStatus)")
                    Text("IWAS enrollment: \(enrollmentStatus)")
                    Text("Profile installation: not available in this demo.")
                }
            }
            .navigationTitle("IWAS Passpoint")
        }
    }

    private func startSession() {
        do {
            guard !venueID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw DemoBackend.Failure.invalidConfiguration
            }
            let backend = try DemoBackend(
                grantEndpoint: grantEndpoint, venueAccessEndpoint: venueAccessEndpoint, token: loginToken
            )
            session = try PasspointProvisioner(environment: .sandbox, accountScope: accountScope) {
                try await backend.grant(for: $0)
            }
            self.backend = backend
            loginToken = ""
            message = "Sandbox session started."
        } catch {
            message = "Enter two HTTPS endpoints on the same backend, a venue ID, an account scope, and a session token."
        }
    }

    private func requestVenueAccess(_ backend: DemoBackend, enrollmentID: String) async throws {
        venueAccessStatus = "Requesting…"
        do {
            let access = try await backend.authorizeVenue(enrollmentID: enrollmentID, venueID: venueID)
            venueAccessStatus = access.status.rawValue
        } catch {
            venueAccessStatus = "Request failed"
            throw error
        }
    }

    private func run(_ operation: @escaping @MainActor () async throws -> Void) {
        busy = true
        message = ""
        Task {
            defer { busy = false }
            do {
                try await operation()
            } catch let failure as Passpoint.HTTPFailure {
                let code = failure.code ?? "HTTP_ERROR"
                let trace = failure.traceId.map { " Trace ID: \($0)." } ?? ""
                message = "IWAS returned \(failure.status) (\(code)).\(trace)"
            } catch let failure as DemoBackend.Failure {
                message = failure.userMessage
            } catch PasspointProvisioner.Error.reconciliationRequired {
                message = "Ask your backend to reconcile the previous enrollment."
            } catch {
                message = "The operation could not be completed. Check your connection and session."
            }
        }
    }
}

private struct DemoBackend: Sendable {
    enum Failure: Error {
        case invalidConfiguration
        case rejected(Int)
        case invalidResponse

        var userMessage: String {
            switch self {
            case .invalidConfiguration: "Check the HTTPS endpoint and session token."
            case let .rejected(status): "The backend returned HTTP \(status)."
            case .invalidResponse: "The backend returned an unexpected response."
            }
        }
    }

    private let grantEndpoint: URL
    private let venueAccessEndpoint: URL
    private let token: String
    private let session: URLSession

    init(grantEndpoint: String, venueAccessEndpoint: String, token: String) throws {
        let grant = try Self.httpsEndpoint(grantEndpoint)
        let venue = try Self.httpsEndpoint(venueAccessEndpoint)
        guard grant.host?.lowercased() == venue.host?.lowercased(),
              (grant.port ?? 443) == (venue.port ?? 443),
              !token.isEmpty, token.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
            throw Failure.invalidConfiguration
        }
        self.grantEndpoint = grant
        self.venueAccessEndpoint = venue
        self.token = token
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        session = URLSession(configuration: configuration, delegate: RejectBackendRedirect(), delegateQueue: nil)
    }

    private static func httpsEndpoint(_ value: String) throws -> URL {
        guard let parts = URLComponents(string: value), parts.scheme?.lowercased() == "https",
              let host = parts.host, !host.isEmpty, parts.user == nil, parts.password == nil,
              parts.fragment == nil, let url = parts.url else {
            throw Failure.invalidConfiguration
        }
        return url
    }

    func grant(for input: PasspointProvisioner.GrantRequest) async throws -> String {
        guard input.environment == .sandbox else { throw Failure.invalidConfiguration }
        let reply: GrantReply = try await post(to: grantEndpoint, body: GrantBody(
            environment: "sandbox", purpose: input.purpose, enrollmentId: input.enrollmentID,
            installationPublicKey: input.installationPublicKey
        ))
        guard !reply.token.isEmpty else { throw Failure.invalidResponse }
        return reply.token
    }

    func authorizeVenue(enrollmentID: String, venueID: String) async throws -> VenueAccessReply {
        let reply: VenueAccessReply = try await post(to: venueAccessEndpoint, body: VenueAccessBody(
            enrollmentId: enrollmentID, venueId: venueID
        ))
        guard reply.enrollmentId == enrollmentID, reply.venueId == venueID else {
            throw Failure.invalidResponse
        }
        return reply
    }

    private func post<Body: Encodable, Reply: Decodable>(to endpoint: URL, body: Body) async throws -> Reply {
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(body)
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw Failure.invalidResponse }
        guard (200..<300).contains(http.statusCode) else { throw Failure.rejected(http.statusCode) }
        guard let reply = try? JSONDecoder().decode(Reply.self, from: data) else {
            throw Failure.invalidResponse
        }
        return reply
    }

    private struct VenueAccessBody: Encodable {
        let enrollmentId: String
        let venueId: String
    }

    struct VenueAccessReply: Decodable {
        enum Status: String, Decodable {
            case granted = "GRANTED"
        }

        let enrollmentId: String
        let venueId: String
        let status: Status
    }

    private struct GrantBody: Encodable {
        let environment: String
        let purpose: PasspointProvisioner.GrantRequest.Purpose
        let enrollmentId: String?
        let installationPublicKey: PasspointInstallationPublicKey
    }

    private struct GrantReply: Decodable {
        let token: String
    }
}

private final class RejectBackendRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}
