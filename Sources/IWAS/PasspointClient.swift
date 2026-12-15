import Foundation

/// Transport for the IWAS Passpoint endpoints. Pass a short-lived grant from your tenant backend.
public struct PasspointClient: Sendable {
    public enum Environment: Sendable {
        case sandbox
        case production

        fileprivate var host: String {
            switch self {
            case .sandbox: "staging.getiwas.com"
            case .production: "getiwas.com"
            }
        }
    }

    typealias Transport = @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)

    private let origin: URLComponents
    private let appId: String?
    private let signer: PasspointProofSigner
    private let transport: Transport

    public init(environment: Environment, appId: String? = nil, signer: PasspointProofSigner) {
        self.init(environment: environment, appId: appId, signer: signer, transport: Self.makeHTTPTransport())
    }

    static func makeHTTPTransport() -> Transport {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        let session = URLSession(
            configuration: configuration,
            delegate: RejectRedirects(),
            delegateQueue: nil
        )

        return { request in
            let (data, response) = try await session.data(for: request)
            guard let httpResponse = response as? HTTPURLResponse else {
                throw Passpoint.ClientError.nonHTTPResponse
            }
            return (data, httpResponse)
        }
    }

    init(environment: Environment, appId: String? = nil, signer: PasspointProofSigner, transport: @escaping Transport) {
        var origin = URLComponents()
        origin.scheme = "https"
        origin.host = environment.host
        self.origin = origin
        self.appId = appId
        self.signer = signer
        self.transport = transport
    }

    public func issue(grant: String, intent: Passpoint.CredentialIntent) async throws -> Passpoint.Issuance {
        try await mutate("enrollments/issue", grant: grant, intent: intent, status: 201)
    }

    public func recoveryCandidates(grant: String, cursor: String? = nil) async throws -> Passpoint.RecoveryCandidates {
        try await send("enrollments/recovery-candidates", grant: grant, status: 200, cursor: cursor)
    }

    public func replaceInstallation(
        enrollmentID: String, grant: String, intent: Passpoint.CredentialIntent
    ) async throws -> Passpoint.RenewalIssuance {
        try await mutate("\(enrollmentPath(enrollmentID))/recover", grant: grant, intent: intent, status: 200)
    }

    public func addInstallation(
        grant: String, intent: Passpoint.CredentialIntent
    ) async throws -> Passpoint.Issuance {
        try await mutate("enrollments/recovery-add", grant: grant, intent: intent, status: 201)
    }

    public func switchAccount(
        enrollmentID: String, grant: String, intent: Passpoint.CredentialIntent
    ) async throws -> Passpoint.Issuance {
        try await mutate("\(enrollmentPath(enrollmentID))/switch-account", grant: grant, intent: intent, status: 200)
    }

    /// Use a manage grant for an active enrollment or a read-only status grant after revoke.
    public func enrollment(enrollmentID: String, grant: String) async throws -> Passpoint.Enrollment {
        try await send(enrollmentPath(enrollmentID), grant: grant, status: 200)
    }

    public func renewCredential(
        enrollmentID: String, grant: String, intent: Passpoint.CredentialIntent
    ) async throws -> Passpoint.RenewalIssuance {
        try await mutate(
            "\(enrollmentPath(enrollmentID))/credentials/renew", grant: grant, intent: intent, status: 200,
            includePlatform: false
        )
    }

    private static let uriComponentCharacters = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"
    )
    private static let grantCharacters = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/="
    )
    private static let apiPrefix = "/api/v1/passpoint/"

    private func enrollmentPath(_ id: String) throws -> String {
        guard !id.isEmpty, id.count <= 128, id != ".", id != "..",
              let encoded = id.addingPercentEncoding(withAllowedCharacters: Self.uriComponentCharacters) else {
            throw Passpoint.ClientError.invalidEnrollmentID
        }
        return "enrollments/\(encoded)"
    }

    private func mutate<Response: Decodable>(
        _ path: String, grant: String, intent: Passpoint.CredentialIntent, status: Int,
        includePlatform: Bool = true
    ) async throws -> Response {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let body = try encoder.encode(CredentialBody(
            csrPem: intent.csrPEM, platform: includePlatform ? "IOS" : nil
        ))
        return try await send(path, grant: grant, status: status, body: body, key: intent.idempotencyKey)
    }

    private func send<Response: Decodable>(
        _ path: String, grant: String, status: Int, cursor: String? = nil, body: Data? = nil, key: UUID? = nil
    ) async throws -> Response {
        guard !grant.isEmpty, grant.rangeOfCharacter(from: Self.grantCharacters.inverted) == nil else {
            throw Passpoint.ClientError.invalidGrant
        }
        var endpoint = origin
        endpoint.percentEncodedPath = Self.apiPrefix + path
        guard let proofTarget = endpoint.url else { throw Passpoint.ClientError.invalidAPIOrigin }
        if let cursor {
            let encoded = cursor.addingPercentEncoding(withAllowedCharacters: Self.uriComponentCharacters) ?? ""
            endpoint.percentEncodedQuery = "cursor=\(encoded)"
        }
        guard let url = endpoint.url else { throw Passpoint.ClientError.invalidAPIOrigin }

        let method = body == nil ? "GET" : "POST"
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        request.httpMethod = method
        request.httpBody = body
        request.setValue("DPoP \(grant)", forHTTPHeaderField: "Authorization")
        if let appId {
            guard PasspointConfiguration.isValidAppID(appId) else {
                throw PasspointConfiguration.Error.invalidField("appId")
            }
            request.setValue(appId, forHTTPHeaderField: "X-IWAS-Passpoint-App-Id")
        }
        request.setValue("application/json, application/problem+json", forHTTPHeaderField: "Accept")
        if body != nil {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        if let key {
            request.setValue(key.uuidString.lowercased(), forHTTPHeaderField: "Idempotency-Key")
        }

        request.setValue(
            try await signer.proof(for: .init(method: method, target: proofTarget, grant: grant, nonce: nil)),
            forHTTPHeaderField: "DPoP"
        )
        var (data, response) = try await transport(request)

        if response.statusCode == 401,
           problem(from: data)?.code == "USE_DPOP_NONCE",
           let nonce = response.value(forHTTPHeaderField: "DPoP-Nonce"), !nonce.isEmpty {
            request.setValue(
                try await signer.proof(for: .init(method: method, target: proofTarget, grant: grant, nonce: nonce)),
                forHTTPHeaderField: "DPoP"
            )
            (data, response) = try await transport(request)
        }

        guard response.statusCode == status else {
            let payload = problem(from: data)
            throw Passpoint.HTTPFailure(
                status: response.statusCode, code: payload?.code, traceId: payload?.traceId,
                retryAfter: response.value(forHTTPHeaderField: "Retry-After")
            )
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let value = try decoder.singleValueContainer()
            let text = try value.decode(String.self)
            if let date = try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(text) {
                return date
            }
            return try Date.ISO8601FormatStyle().parse(text)
        }
        guard let decoded = try? decoder.decode(Response.self, from: data) else {
            throw Passpoint.ClientError.invalidResponse(status: status)
        }
        return decoded
    }

    private struct CredentialBody: Encodable {
        let csrPem: String
        let platform: String?
    }

    private struct ProblemBody: Decodable {
        let code: String
        let traceId: String
    }

    private func problem(from data: Data) -> ProblemBody? {
        try? JSONDecoder().decode(ProblemBody.self, from: data)
    }
}

private final class RejectRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}
