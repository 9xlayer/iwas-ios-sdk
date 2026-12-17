import Foundation
import Testing
@testable import IWAS

private actor RenewalBackend {
    var count = 0
    var first: URLRequest?

    func send(_ request: URLRequest) throws -> (Data, HTTPURLResponse) {
        let url = try #require(request.url)
        let renew = url.path.hasSuffix("/credentials/renew")
        if renew {
            count += 1
            if count == 1 {
                first = request
                throw URLError(.networkConnectionLost)
            }
            #expect(first?.value(forHTTPHeaderField: "Idempotency-Key") == request.value(forHTTPHeaderField: "Idempotency-Key"))
            #expect(first?.httpBody == request.httpBody)
        }
        let fixture = renew ? "renewal-issuance" : (request.httpMethod == "GET" ? "enrollment-promoted" : "issuance")
        let file = try #require(Bundle.module.url(forResource: fixture, withExtension: "json", subdirectory: "Fixtures"))
        let json = try String(contentsOf: file, encoding: .utf8)
            .replacingOccurrences(of: "2026-", with: "2098-")
            .replacingOccurrences(of: "2027-", with: "2099-")
        let status = fixture == "issuance" ? 201 : 200
        return (Data(json.utf8), try #require(HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)))
    }
}

@MainActor @Test func retryAfterRestartInstallsReplacementAndPromotesOnlyOnStatus() async throws {
    let store = MemoryKeyStore()
    let backend = RenewalBackend()
    func sdk() throws -> PasspointProvisioner {
        try PasspointProvisioner(environment: .sandbox, appId: "app", accountScope: "account",
            grantProvider: { request in
                if request.purpose != .issue {
                    #expect(request.purpose == .manage && request.enrollmentID == "enrollment-A")
                }
                return "grant"
            }, vault: PasspointVault(store: store), transport: { try await backend.send($0) })
    }
    let active = try await sdk().issue()
    do {
        _ = try await sdk().renewCredential(enrollmentID: active.enrollmentId)
        Issue.record("Expected lost response")
    } catch is URLError {}
    let staged = try await sdk().renewCredential(enrollmentID: active.enrollmentId)
    _ = try await sdk().renewCredential(enrollmentID: active.enrollmentId)
    #expect(await backend.count == 2)
    let existing = try await sdk().issue()
    #expect(existing.credential.credentialId == active.credential.credentialId)
    let setup = try await sdk().setupWiFi(preflight: {}, install: { _ in .applied })
    #expect(setup.issuance.credential.credentialId == staged.credential.credentialId)
    _ = try await sdk().enrollment(enrollmentID: active.enrollmentId)
    let promoted = try await sdk().issue()
    #expect(promoted.credential.credentialId == staged.credential.credentialId)
}

@Test(arguments: ["EXPIRED", "CANCELLED", "REVOKED", "PROMOTED"])
func reconcileOnlyMatchingRotation(terminal: String) async throws {
    let store = MemoryKeyStore()
    let now = Date(timeIntervalSince1970: 1_780_000_000)
    let vault = PasspointVault(store: store, now: { now })
    let scope = "rotation"
    let original = try await vault.prepareIssue(scope: scope)
    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601
    func fixture(_ name: String) throws -> String {
        let file = try #require(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures"))
        return try String(contentsOf: file, encoding: .utf8).replacingOccurrences(of: ".123Z", with: "Z")
    }
    let active = try decoder.decode(Passpoint.Issuance.self, from: Data(fixture("issuance").utf8))
    try await vault.completeIssue(scope: scope, id: original.intent.idempotencyKey, receipt: active)
    let id = active.enrollmentId
    let pending = try await vault.prepareRenewal(scope, id)
    try await vault.submitRenewal(scope, id, pending.id)
    let staged = try decoder.decode(Passpoint.RenewalIssuance.self, from: Data(fixture("renewal-issuance").utf8))
    try await vault.finishRenewal(scope, id, pending.id, staged)
    let oldKey = scope + ".eap." + original.intent.idempotencyKey.uuidString
    let newKey = scope + ".eap." + pending.id.uuidString
    let first = try await vault.eapPublicKey(scope: scope, issuance: active)
    let second = try await vault.eapPublicKey(scope: scope, issuance: staged.issuance)
    #expect(first != second)
    let promoted = try fixture("enrollment-promoted")
    let stale = promoted.replacingOccurrences(of: "renewal-A", with: "unrelated")
    try await vault.reconcile(scope, decoder.decode(Passpoint.Enrollment.self, from: Data(stale.utf8)))
    #expect(try store.key(tag: oldKey) != nil)
    if terminal == "REVOKED" {
        try await vault.discardRevokedIssue(scope: scope, enrollmentID: id)
        #expect(try store.key(tag: scope + ".installation") != nil)
    } else {
        let status = terminal == "PROMOTED" ? promoted : promoted
            .replacingOccurrences(of: "PROMOTED", with: terminal)
            .replacingOccurrences(of: "\"activeCredentialId\": \"credential-A2\"", with: "\"activeCredentialId\": \"credential-A1\"")
        try await vault.reconcile(scope, decoder.decode(Passpoint.Enrollment.self, from: Data(status.utf8)))
    }
    #expect(try (store.key(tag: oldKey) != nil) == (terminal == "EXPIRED" || terminal == "CANCELLED"))
    #expect(try (store.key(tag: newKey) != nil) == (terminal == "PROMOTED"))
}

@Test(arguments: ["EXPIRED", "PROMOTED"])
func offlineRestartAtOverlapDeadlineWaitsForStatus(outcome: String) async throws {
    let store = MemoryKeyStore()
    let scope = "offline-renewal"
    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601
    func fixture(_ name: String) throws -> String {
        let file = try #require(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures"))
        return try String(contentsOf: file, encoding: .utf8).replacingOccurrences(of: ".123Z", with: "Z")
    }
    let active = try decoder.decode(Passpoint.Issuance.self, from: Data(fixture("issuance").utf8))
    let staged = try decoder.decode(Passpoint.RenewalIssuance.self, from: Data(fixture("renewal-issuance").utf8))
    let deadline = staged.renewal.overlapEndsAt
    let vault = PasspointVault(store: store, now: { deadline.addingTimeInterval(-1) })
    let original = try await vault.prepareIssue(scope: scope).intent.idempotencyKey
    try await vault.completeIssue(scope: scope, id: original, receipt: active)
    let id = active.enrollmentId
    let pending = try await vault.prepareRenewal(scope, id)
    try await vault.submitRenewal(scope, id, pending.id)
    try await vault.finishRenewal(scope, id, pending.id, staged)
    #expect(try await vault.installationReceipt(scope, active).credential.credentialId == staged.credential.credentialId)

    let restarted = PasspointVault(store: store, now: { deadline })
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) {
        try await restarted.installationReceipt(scope, active)
    }
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) {
        try await restarted.prepareRenewal(scope, id)
    }
    let oldKey = scope + ".eap." + original.uuidString
    let newKey = scope + ".eap." + pending.id.uuidString
    #expect(try store.key(tag: oldKey) != nil)
    #expect(try store.key(tag: newKey) != nil)
    let promoted = outcome == "PROMOTED"
    let expected = promoted ? staged.issuance : active
    let json = try fixture("enrollment-promoted")
        .replacingOccurrences(of: "PROMOTED", with: outcome)
        .replacingOccurrences(of: "\"activeCredentialId\": \"credential-A2\"",
                              with: "\"activeCredentialId\": \"\(expected.credential.credentialId)\"")
    let status = try decoder.decode(Passpoint.Enrollment.self, from: Data(json.utf8))
    try await restarted.reconcile(scope, status)
    try await restarted.reconcile(scope, status)
    #expect(try (store.key(tag: oldKey) != nil) == !promoted)
    #expect(try (store.key(tag: newKey) != nil) == promoted)
    #expect(try await restarted.prepareIssue(scope: scope).intent.idempotencyKey == (promoted ? pending.id : original))
}
