import CryptoKit
import Foundation
import Testing
@testable import IWAS

@Suite("IWAS Passpoint SDK transport")
struct PasspointClientTests {
    private let intent = Passpoint.CredentialIntent(
        idempotencyKey: UUID(uuidString: "c11cfe40-d930-4e67-a36f-e49f387228ac")!,
        csrPEM: "synthetic fixture CSR"
    )

    @Test
    func SDKOperationsMatchContract() async throws {
        let transport = FixtureTransport([
            .json(201, "issuance"), .json(200, "recovery-candidates"),
            .json(200, "renewal-issuance"), .json(201, "issuance"),
            .json(200, "issuance"), .json(200, "enrollment-pending"),
            .json(200, "renewal-issuance"),
        ])
        let client = makeClient(transport)

        let issue = try await client.issue(grant: "issue-grant", intent: intent)
        #expect(issue.profile.homeSp == "tenant-a.example.test")
        #expect(issue.credential.certificateChainPem.count == 1)
        let expiration = try Date.ISO8601FormatStyle(includingFractionalSeconds: true)
            .parse("2027-02-28T12:00:00.123Z")
        #expect(issue.credential.notAfter == expiration)

        let candidates = try await client.recoveryCandidates(grant: "list-grant", cursor: "next+token/=?")
        #expect(candidates.items.first?.platform == .iOS)
        #expect(candidates.nextCursor == "next+token/=?")

        #expect(try await client.replaceInstallation(
            enrollmentID: "enrollment-A", grant: "replace-grant", intent: intent
        ).renewal.state == .pendingEAP)
        _ = try await client.addInstallation(grant: "add-grant", intent: intent)
        _ = try await client.switchAccount(enrollmentID: "enrollment-A", grant: "switch-grant", intent: intent)
        let status = try await client.enrollment(enrollmentID: "enrollment-A", grant: "manage-grant")
        #expect(status.activeCredentialId == "credential-A1")
        #expect(status.pendingCredentialId == "credential-A2")
        #expect(status.latestRenewal?.operationId == "renewal-A")
        _ = try await client.renewCredential(enrollmentID: "enrollment-A", grant: "manage-grant", intent: intent)

        let requests = await transport.requests
        let root = "https://staging.getiwas.com/api/v1/passpoint/enrollments"
        #expect(requests.map { $0.url?.absoluteString } == [
            "\(root)/issue", "\(root)/recovery-candidates?cursor=next%2Btoken%2F%3D%3F",
            "\(root)/enrollment-A/recover", "\(root)/recovery-add",
            "\(root)/enrollment-A/switch-account", "\(root)/enrollment-A",
            "\(root)/enrollment-A/credentials/renew",
        ])
        #expect(requests.map(\.httpMethod) == ["POST", "GET", "POST", "POST", "POST", "GET", "POST"])
        #expect(requests[1].value(forHTTPHeaderField: "DPoP") == "GET \(root)/recovery-candidates")
        for index in [0, 2, 3, 4, 6] {
            let request = requests[index]
            let body = try JSONDecoder().decode([String: String].self, from: #require(request.httpBody))
            #expect(body == (index == 6
                ? ["csrPem": intent.csrPEM] : ["csrPem": intent.csrPEM, "platform": "IOS"]))
            #expect(request.value(forHTTPHeaderField: "Idempotency-Key") == intent.idempotencyKey.uuidString.lowercased())
            #expect(request.value(forHTTPHeaderField: "Content-Type") == "application/json")
        }
        #expect(requests[5].value(forHTTPHeaderField: "Idempotency-Key") == nil)
        #expect(requests[5].value(forHTTPHeaderField: "Authorization") == "DPoP manage-grant")
    }

    @Test
    func nonceChallengeReusesIntentAndSignsFreshProofOnlyOnce() async throws {
        let transport = FixtureTransport([
            .json(401, "problem-nonce", ["dpop-nonce": "api-nonce"]),
            .json(401, "problem-nonce", ["DPoP-Nonce": "another-nonce"]),
            .json(201, "issuance"),
        ])
        let key = P256.Signing.PrivateKey()
        let client = makeClient(transport, signer: .es256(using: key))
        await #expect(throws: Passpoint.HTTPFailure.self) {
            try await client.issue(grant: "original", intent: intent)
        }
        _ = try await client.issue(grant: "refreshed", intent: intent)

        let requests = await transport.requests
        #expect(requests.count == 3)
        let target = try #require(requests[0].url?.absoluteString)
        var ids = Set<String>()
        for (index, request) in requests.enumerated() {
            let proof = try verifiedProof(from: request, key: key.publicKey)
            ids.insert(proof.jti)
            #expect(proof.htm == "POST")
            #expect(proof.htu == target)
            #expect(abs(TimeInterval(proof.iat) - Date().timeIntervalSince1970) < 60)
            #expect(proof.nonce == (index == 1 ? "api-nonce" : nil))
            #expect(proof.ath == digest(index == 2 ? "refreshed" : "original"))
            #expect(request.httpBody == requests[0].httpBody)
            #expect(request.value(forHTTPHeaderField: "Idempotency-Key") ==
                requests[0].value(forHTTPHeaderField: "Idempotency-Key"))
        }
        #expect(ids.count == 3)
    }

    @Test
    func successfulNonceChallengeReturnsTheReceipt() async throws {
        let transport = FixtureTransport([
            .json(401, "problem-nonce", ["DPoP-Nonce": "fixture-nonce"]),
            .json(201, "issuance"),
        ])
        let key = P256.Signing.PrivateKey()
        let client = makeClient(transport, signer: .es256(using: key))
        let issuance = try await client.issue(grant: "fixture-grant", intent: intent)
        #expect(issuance.enrollmentId == "enrollment-A")

        let requests = await transport.requests
        try #require(requests.count == 2)
        let first = try verifiedProof(from: requests[0], key: key.publicKey)
        let retry = try verifiedProof(from: requests[1], key: key.publicKey)
        #expect(first.nonce == nil)
        #expect(retry.nonce == "fixture-nonce")
        #expect(first.jti != retry.jti)
        #expect(requests[0].httpBody == requests[1].httpBody)

        let publicKey = PasspointInstallationPublicKey(key.publicKey)
        let encodedKey = try JSONEncoder().encode(publicKey)
        #expect(try JSONDecoder().decode([String: String].self, from: encodedKey) == [
            "kty": "EC", "crv": "P-256", "x": publicKey.x, "y": publicKey.y,
        ])
    }

    @Test
    func lostResponseAndGrantRefreshPreserveMutation() async throws {
        let transport = FixtureTransport([.lostResponse, .json(401, "problem-expired"), .json(201, "issuance")])
        let client = makeClient(transport, signer: .es256(using: P256.Signing.PrivateKey()))
        await #expect(throws: URLError.self) { try await client.issue(grant: "old", intent: intent) }
        do {
            _ = try await client.issue(grant: "old", intent: intent)
            Issue.record("Expected TOKEN_EXPIRED")
        } catch let failure as Passpoint.HTTPFailure {
            #expect(failure.code == "TOKEN_EXPIRED")
        }
        _ = try await client.issue(grant: "fresh", intent: intent)
        let requests = await transport.requests
        #expect(Set(requests.map(\.httpBody)).count == 1)
        #expect(Set(requests.map { $0.value(forHTTPHeaderField: "Idempotency-Key") }).count == 1)
        #expect(Set(requests.compactMap { $0.value(forHTTPHeaderField: "DPoP") }).count == 3)
        #expect(requests.last?.value(forHTTPHeaderField: "Authorization") == "DPoP fresh")
    }

    @Test(arguments: [
        FailureCase(status: 409, fixture: "problem-progress", code: "OPERATION_IN_PROGRESS", retryAfter: "2"),
        FailureCase(status: 409, fixture: "problem-conflict", code: "IDEMPOTENCY_CONFLICT", retryAfter: nil),
        FailureCase(status: 503, fixture: "problem-unavailable", code: "TEMPORARILY_UNAVAILABLE",
                    retryAfter: "Fri, 04 Dec 2026 12:15:00 GMT"),
    ])
    func mapsHTTPFailureWithoutRetryingMutation(_ example: FailureCase) async throws {
        let headers = example.retryAfter.map { ["Retry-After": $0] } ?? [:]
        let transport = FixtureTransport([.json(example.status, example.fixture, headers)])
        let client = makeClient(transport)
        do {
            _ = try await client.issue(grant: "fixture", intent: intent)
            Issue.record("Expected a problem response")
        } catch let error as Passpoint.HTTPFailure {
            #expect(error.status == example.status)
            #expect(error.code == example.code)
            #expect(error.traceId == "trace-\(example.fixture)")
            #expect(error.retryAfter == example.retryAfter)
        }
        #expect(await transport.requests.count == 1)
    }

    @Test
    func authoritativeReadsDecodePromotionAndRevocation() async throws {
        let transport = FixtureTransport([.json(200, "enrollment-promoted"), .json(200, "enrollment-revoked")])
        let client = makeClient(transport)
        let promoted = try await client.enrollment(enrollmentID: "enrollment-A", grant: "manage-grant")
        #expect(promoted.latestRenewal?.state == .promoted)
        #expect(promoted.activeCredentialId == "credential-A2")
        let revoked = try await client.enrollment(enrollmentID: "enrollment-A", grant: "status-grant")
        #expect(revoked.state == .revoked)
        #expect(revoked.activeCredentialId == nil)
        #expect(revoked.latestRenewal?.reason == .enrollmentRevoked)
        #expect(revoked.latestRevocation?.state == .deadlineUnverified)
        #expect(revoked.latestRevocation?.evidence == nil)
        #expect(await transport.requests.last?.value(forHTTPHeaderField: "Authorization") == "DPoP status-grant")
    }

    @Test
    func rejectsInvalidSuccessAndPreservesUnhandledHTTPStatus() async throws {
        let transport = FixtureTransport([
            .raw(200, #"{"enrollmentId":"enrollment-A","state":"ACTIVE"}"#),
            .raw(502, "proxy error"),
        ])
        let client = makeClient(transport)
        await #expect(throws: Passpoint.ClientError.invalidResponse(status: 200)) {
            try await client.enrollment(enrollmentID: "enrollment-A", grant: "manage-grant")
        }
        do {
            _ = try await client.enrollment(enrollmentID: "enrollment-A", grant: "manage-grant")
            Issue.record("Expected an HTTP failure")
        } catch let error as Passpoint.HTTPFailure {
            #expect(error.status == 502)
            #expect(error.code == nil)
            #expect(error.traceId == nil)
        }
    }

    @Test
    func rejectsUnsafeInputWhileEncodingEnrollmentAsOneSegment() async throws {
        let transport = FixtureTransport([.json(200, "enrollment-pending")])
        let signer = PasspointProofSigner { "proof \($0.target.absoluteString)" }
        let client = makeClient(transport, signer: signer)
        await #expect(throws: Passpoint.ClientError.invalidEnrollmentID) {
            try await client.enrollment(enrollmentID: "..", grant: "manage-grant")
        }
        await #expect(throws: Passpoint.ClientError.invalidGrant) {
            try await client.enrollment(enrollmentID: "A", grant: "bad grant")
        }
        _ = try await client.enrollment(enrollmentID: "A/B?C#D", grant: "manage-grant")
        let requests = await transport.requests
        #expect(requests.count == 1)
        #expect(requests.first?.url?.absoluteString ==
            "https://staging.getiwas.com/api/v1/passpoint/enrollments/A%2FB%3FC%23D")
    }

    @Test(arguments: [
        (PasspointClient.Environment.sandbox, "staging.getiwas.com"),
        (PasspointClient.Environment.production, "getiwas.com"),
    ])
    func usesTheSelectedEnvironmentForRequestAndProof(
        _ environment: PasspointClient.Environment, _ host: String
    ) async throws {
        let transport = FixtureTransport([.json(200, "recovery-candidates")])
        let client = makeClient(transport, environment: environment)
        _ = try await client.recoveryCandidates(grant: "sandbox-or-production-grant", cursor: "next")
        let request = try #require(await transport.requests.first)
        let target = "https://\(host)/api/v1/passpoint/enrollments/recovery-candidates"
        #expect(request.url?.absoluteString == target + "?cursor=next")
        #expect(request.value(forHTTPHeaderField: "DPoP") == "GET " + target)
    }

    private func makeClient(
        _ transport: FixtureTransport,
        environment: PasspointClient.Environment = .sandbox,
        signer: PasspointProofSigner = .init { "\($0.method) \($0.target.absoluteString)" }
    ) -> PasspointClient {
        PasspointClient(environment: environment, signer: signer) { request in
            try await transport.send(request)
        }
    }

    struct FailureCase: Sendable {
        let status: Int
        let fixture: String
        let code: String
        let retryAfter: String?
    }
}

private actor FixtureTransport {
    enum Reply {
        case json(Int, String, [String: String] = [:])
        case raw(Int, String)
        case lostResponse
    }

    private var replies: [Reply]
    private(set) var requests: [URLRequest] = []

    init(_ replies: [Reply]) {
        self.replies = replies
    }

    func send(_ request: URLRequest) throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        try #require(!replies.isEmpty)
        switch replies.removeFirst() {
        case let .json(status, name, headers):
            let url = try #require(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures"))
            return try response(to: request, data: Data(contentsOf: url), status: status, headers: headers)
        case let .raw(status, text):
            return try response(to: request, data: Data(text.utf8), status: status, headers: [:])
        case .lostResponse:
            throw URLError(.networkConnectionLost)
        }
    }

    private func response(
        to request: URLRequest, data: Data, status: Int, headers: [String: String]
    ) throws -> (Data, HTTPURLResponse) {
        let url = try #require(request.url)
        let response = try #require(HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: headers))
        return (data, response)
    }
}

private struct ProofClaims: Decodable {
    let jti: String
    let htm: String
    let htu: String
    let iat: Int
    let ath: String
    let nonce: String?
}

private struct ProofHeader: Decodable {
    struct JWK: Decodable {
        let kty: String
        let crv: String
        let x: String
        let y: String
    }

    let typ: String
    let alg: String
    let jwk: JWK
}

private func verifiedProof(from request: URLRequest, key: P256.Signing.PublicKey) throws -> ProofClaims {
    let value = try #require(request.value(forHTTPHeaderField: "DPoP"))
    let sections = value.split(separator: ".")
    try #require(sections.count == 3)
    let header = try JSONDecoder().decode(ProofHeader.self, from: decodeBase64URL(sections[0]))
    let signature = try P256.Signing.ECDSASignature(rawRepresentation: decodeBase64URL(sections[2]))
    let message = Data(sections.prefix(2).joined(separator: ".").utf8)
    #expect(key.isValidSignature(signature, for: message))
    #expect(header.typ == "dpop+jwt")
    #expect(header.alg == "ES256")
    #expect(header.jwk.kty == "EC")
    #expect(header.jwk.crv == "P-256")
    let x = try decodeBase64URL(header.jwk.x)
    let y = try decodeBase64URL(header.jwk.y)
    #expect(Data([4]) + x + y == key.x963Representation)
    return try JSONDecoder().decode(ProofClaims.self, from: decodeBase64URL(sections[1]))
}

private func decodeBase64URL(_ value: some StringProtocol) throws -> Data {
    let base64 = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    let padding = String(repeating: "=", count: (4 - base64.count % 4) % 4)
    return try #require(Data(base64Encoded: base64 + padding))
}

private func digest(_ grant: String) -> String {
    Data(SHA256.hash(data: Data(grant.utf8))).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}
