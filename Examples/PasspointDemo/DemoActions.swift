import Foundation
import IWAS
import SwiftUI

struct DemoBackend: Sendable {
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

    func revoke(appID: String, id: String) async throws {
        struct Reply: Decodable {
            let accepted: Bool
            let enrollmentId: String
        }
        let body = ["appId": appID, "environment": "sandbox", "purpose": "revoke", "enrollmentId": id]
        let reply: Reply = try await post(to: grantEndpoint, body: body)
        guard reply.accepted, reply.enrollmentId == id else { throw Failure.invalidResponse }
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

struct DemoAccount {
    let endpoint: String
    let scope: String
    let backend: DemoBackend
    let sdk: PasspointProvisioner

    init(endpoint: String, scope: String, token: String) throws {
        self.scope = scope
        self.endpoint = endpoint
        let client = try DemoBackend(grantEndpoint: endpoint, token: token)
        backend = client
        sdk = try PasspointProvisioner.configure(accountScope: scope) { try await client.grant(for: $0) }
    }
}

enum DemoActionError: String, Error {
    case occupied = "Use a fresh installation scope with a verified session."
    case invalidTarget = "Enter a different scope and a recently verified incoming session."
    case missing = "Refresh the enrollment before continuing."
}

struct DemoActions: View {
    let account: DemoAccount
    let appID: String
    let id: String?
    let run: (@escaping @MainActor () async throws -> Void) -> Void
    let select: (DemoAccount, String?, String) -> Void
    @State private var page: Passpoint.RecoveryCandidates?
    @State private var scope = ""
    @State private var token = ""
    @State private var confirmation: Action?
    private let ready = "Credential ready. Use Install Wi-Fi to apply it. Network access is unverified."

    private enum Action: Identifiable {
        case add, replace(String), transfer, renew, revoke
        var id: String { message }
        var message: String {
            switch self {
            case .add: "Add an installation while keeping the other devices active?"
            case let .replace(id): "Replace \(id)? The old device will lose management access."
            case .transfer: "Switch accounts and revoke the outgoing enrollment?"
            case .renew: "Request a new credential? Installation and EAP confirmation are separate steps."
            case .revoke: "Block new access? Existing sessions may take time to close."
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Manage access").font(.headline)
            Button("Add installation") { confirmation = .add }
            Button("Replace installation") { list(nil) }
            if let page {
                if page.items.isEmpty { Text("No eligible installations.") }
                ForEach(page.items, id: \.enrollmentId) { item in
                    Button {
                        confirmation = .replace(item.enrollmentId)
                    } label: {
                        VStack(alignment: .leading) {
                            Text(item.label ?? item.platform.rawValue)
                            Text(item.createdAt.formatted())
                            Text(item.enrollmentId).font(.caption.monospaced())
                        }
                    }
                }
                if let cursor = page.nextCursor { Button("Next page") { list(cursor) } }
            }
            Button("Renew credential") { confirmation = .renew }.disabled(id == nil)
            Button("Revoke access", role: .destructive) { confirmation = .revoke }.disabled(id == nil)
            Divider()
            Text("New session").font(.headline)
            Text("Use a fresh scope for recovery or a different verified account for Switch.").font(.footnote)
            TextField("Account scope", text: $scope)
            SecureField("Session token", text: $token)
            Button("Open session without switching") { openSession() }
            Button("Switch account") { confirmation = .transfer }
                .disabled(scope.isEmpty || token.isEmpty)
        }
        .textFieldStyle(.roundedBorder)
        .textInputAutocapitalization(.never)
        .autocorrectionDisabled()
        .buttonStyle(.bordered)
        .alert(item: $confirmation) { action in
            Alert(title: Text(action.message), primaryButton: .destructive(Text("Confirm")) {
                perform(action)
            }, secondaryButton: .cancel())
        }
    }

    private func list(_ cursor: String?) {
        run {
            guard try await account.sdk.savedEnrollmentID() == nil else { throw DemoActionError.occupied }
            page = try await account.sdk.recoveryCandidates(cursor: cursor)
        }
    }

    private func incoming() throws -> DemoAccount {
        let name = scope.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name != account.scope, !token.isEmpty else { throw DemoActionError.invalidTarget }
        defer { token = "" }
        return try DemoAccount(endpoint: account.endpoint, scope: name, token: token)
    }

    private func openSession() {
        run {
            let next = try incoming()
            let saved = try await next.sdk.savedEnrollmentID()
            select(next, saved, "Session opened. Previous access was left unchanged.")
        }
    }

    private func perform(_ action: Action) {
        run {
            switch action {
            case .add:
                guard try await account.sdk.savedEnrollmentID() == nil else { throw DemoActionError.occupied }
                let receipt = try await account.sdk.addInstallation()
                select(account, receipt.enrollmentId, ready)
            case let .replace(chosen):
                let receipt = try await account.sdk.replaceInstallation(enrollmentID: chosen)
                select(account, receipt.enrollmentId, ready)
            case .transfer:
                let next = try incoming()
                let pending = try await next.sdk.pendingSwitchEnrollmentID(from: account.sdk)
                guard let id = pending ?? id else { throw DemoActionError.missing }
                let receipt = try await next.sdk.switchAccount(from: account.sdk, enrollmentID: id, confirmed: true)
                Enforcement(app: appID, scope: account.scope).remember(id)
                select(next, receipt.enrollmentId, ready)
            case .renew:
                guard let id else { throw DemoActionError.missing }
                _ = try await account.sdk.renewCredential(enrollmentID: id)
                select(account, id, ready)
            case .revoke:
                guard let id else { throw DemoActionError.missing }
                try await account.backend.revoke(appID: appID, id: id)
                Enforcement(app: appID, scope: account.scope).remember(id)
                select(account, nil, "Revocation accepted. Check status for enforcement.")
            }
            page = nil
        }
    }
}
