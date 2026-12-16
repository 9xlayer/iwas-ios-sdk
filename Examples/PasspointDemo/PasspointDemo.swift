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
    @Environment(\.scenePhase) private var scenePhase
    @State private var monitor: PasspointLifecycle?
    @State private var observation: Task<Void, Never>?
    @State private var configuration: PasspointConfiguration?
    @State private var configurationError: String?
    @State private var session: PasspointProvisioner?
    @State private var issuedHomeSP: String?
    @State private var enrollmentStatus = "Not checked"
    @State private var installationStatus = "Not started"
    @State private var enrollmentID: String?
    @State private var message = ""
    @State private var busy = false
    @State private var showsInstallReview = false
    @State private var acceptedInstall = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    Label("IWAS", systemImage: "wifi")
                        .font(.headline.monospaced())
                        .foregroundStyle(Color.accentColor)

                    Text(session == nil ? "Set up Wi-Fi" : "Your Wi-Fi profile")
                        .font(.largeTitle.bold())
                    if let warning = configurationError {
                        Label(warning, systemImage: "exclamationmark.circle")
                    } else if configuration == nil {
                        ProgressView("Loading PasspointConfig.json")
                    }

                    if session != nil {
                        VStack(alignment: .leading, spacing: 12) {
                            Label(installationStatus, systemImage: "wifi")
                                .font(.headline)
                            if let issuedHomeSP { Text(issuedHomeSP).font(.subheadline) }
                            Text("IWAS enrollment: \(enrollmentStatus)")
                            if let enrollmentID {
                                Text("Enrollment ID: \(enrollmentID)")
                                    .font(.footnote.monospaced())
                                    .textSelection(.enabled)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                        .background(.thinMaterial)
                    }
                    if !message.isEmpty {
                        Label(message, systemImage: "info.circle")
                            .accessibilityIdentifier("setup-message")
                    }
                }
                .frame(maxWidth: 520)
                .frame(maxWidth: .infinity, alignment: .center)
                .padding(24)
            }
            .safeAreaInset(edge: .bottom) {
                if let session {
                    VStack(spacing: 12) {
                        Button {
                            acceptedInstall = false
                            showsInstallReview = true
                        } label: {
                            Text("Install Wi-Fi").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        Button("Refresh status") { refreshStatus(using: session) }
                            .disabled(enrollmentID == nil)
                    }
                    .controlSize(.large)
                    .disabled(busy)
                    .padding(24)
                    .background(.regularMaterial)
                }
            }
        }
        .task { loadConfiguration() }
        .onChange(of: scenePhase) { phase in
            observation?.cancel()
            if phase == .active, let session, !busy { refreshStatus(using: session) }
        }
        .onDisappear { observation?.cancel() }
        .sheet(isPresented: $showsInstallReview) {
            if let session {
                installReview(using: session)
                    .interactiveDismissDisabled(busy)
            }
        }
    }

    private func installReview(using session: PasspointProvisioner) -> some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    Text("Review Wi-Fi setup").font(.title.bold())
                    Text("Install a Passpoint profile for your organization's eligible locations. iOS may ask you to approve adding the Wi-Fi configuration.")
                    Toggle("I agree to install the Wi-Fi profile on this device", isOn: $acceptedInstall)
                    if busy { ProgressView("Installing Wi-Fi…") }
                    if !message.isEmpty { Text(message) }
                    Button("Confirm and install") {
                        run {
                            do {
                                try await installWiFi(using: session)
                                showsInstallReview = false
                            } catch {
                                acceptedInstall = false
                                throw error
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!acceptedInstall || busy)
                }
                .padding(24)
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { showsInstallReview = false }
                        .disabled(busy)
                }
            }
        }
    }

    private func refreshStatus(using session: PasspointProvisioner) {
        guard let enrollmentID else { return }
        observation?.cancel()
        let current = monitor ?? PasspointLifecycle(provisioner: session, enrollmentID: enrollmentID)
        monitor = current
        observation = Task { @MainActor in
            do {
                try await current.observe { snapshot in
                    enrollmentStatus = snapshot.network.rawValue
                }
            } catch {
                if !Task.isCancelled {
                    enrollmentStatus = current.snapshot.network.rawValue + " (stale)"
                }
            }
        }
    }

    private func loadConfiguration() {
        guard session == nil else { return }
        do {
            let loaded = try PasspointConfiguration.load()
            guard loaded.environment == .sandbox else {
                throw PasspointConfiguration.Error.invalidField("environment (demo requires sandbox)")
            }
            configurationError = nil
            configuration = loaded
            startSession()
        } catch {
            configuration = nil
            configurationError = error.localizedDescription
        }
    }

    private func startSession() {
        do {
            guard configuration != nil else { return }
            let environment = ProcessInfo.processInfo.environment
            guard let accountScope = environment["IWAS_DEMO_ACCOUNT_SCOPE"],
                  !accountScope.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  let loginToken = environment["IWAS_DEMO_SESSION_TOKEN"], !loginToken.isEmpty else {
                message = "Set IWAS_DEMO_ACCOUNT_SCOPE and IWAS_DEMO_SESSION_TOKEN in your local Xcode Run scheme."
                return
            }
            guard let grantEndpoint = environment["IWAS_DEMO_GRANT_URL"] else {
                message = "Set IWAS_DEMO_GRANT_URL in your local Xcode Run scheme."
                return
            }
            let backend = try DemoBackend(
                grantEndpoint: grantEndpoint,
                token: loginToken
            )
            session = try PasspointProvisioner.configure(
                accountScope: accountScope
            ) { request in
                try await backend.grant(for: request)
            }
            if let session {
                run {
                    enrollmentID = try await session.savedEnrollmentID()
                    if scenePhase == .active { refreshStatus(using: session) }
                }
            }
        } catch {
            message = "Check your demo backend URLs, account scope and session token."
        }
    }

    private func installWiFi(using session: PasspointProvisioner) async throws {
        installationStatus = "Preparing…"
        do {
            let result = try await session.setupWiFi()
            if enrollmentID != result.issuance.enrollmentId { monitor = nil }
            enrollmentID = result.issuance.enrollmentId
            refreshStatus(using: session)
            monitor?.installation(result.configuration == .applied ? .applied : .alreadyAssociated)
            issuedHomeSP = result.issuance.profile.homeSp
            switch result.configuration {
            case .applied:
                installationStatus = "Applied. EAP-TLS connection unverified."
            case .alreadyAssociated:
                installationStatus = "Already associated. Credential confirmation pending."
            }
        } catch let failure as PasspointSetupFailure {
            if let id = failure.enrollmentID {
                if enrollmentID != id { monitor = nil }
                enrollmentID = id
                refreshStatus(using: session)
                monitor?.installation(.failed)
            }
            installationStatus = failure.stage == .installation ? failure.localizedDescription : "Not applied"
            throw failure
        } catch {
            installationStatus = "Setup incomplete. Tap Install Wi-Fi to retry."
            throw error
        }
    }

    private func setupMessage(_ failure: PasspointSetupFailure) -> String {
        let prefix = "Setup [\(failure.stage.rawValue)]"
        switch failure.underlyingError {
        case let response as Passpoint.HTTPFailure:
            let trace = response.traceId.map { " Trace ID: \($0)." } ?? ""
            return "\(prefix): IWAS returned HTTP \(response.status).\(trace)"
        case let backend as DemoBackend.Failure:
            return "\(prefix): \(backend.userMessage)"
        case PasspointProvisioner.Error.reconciliationRequired:
            return "\(prefix): Ask your backend to reconcile the previous enrollment."
        default:
            return "\(prefix): \(failure.localizedDescription)"
        }
    }

    private func run(_ operation: @escaping @MainActor () async throws -> Void) {
        busy = true
        message = ""
        Task {
            defer { busy = false }
            do {
                try await operation()
            } catch let failure as PasspointSetupFailure {
                message = setupMessage(failure)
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
    private let token: String
    private let session: URLSession

    init(grantEndpoint: String, token: String) throws {
        let grant = try Self.httpsEndpoint(grantEndpoint)
        guard !token.isEmpty, token.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
            throw Failure.invalidConfiguration
        }
        self.grantEndpoint = grant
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
            appId: input.appId, environment: "sandbox", purpose: input.purpose, enrollmentId: input.enrollmentID,
            installationPublicKey: input.installationPublicKey
        ))
        guard !reply.token.isEmpty else { throw Failure.invalidResponse }
        return reply.token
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

    private struct GrantBody: Encodable {
        let appId: String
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
