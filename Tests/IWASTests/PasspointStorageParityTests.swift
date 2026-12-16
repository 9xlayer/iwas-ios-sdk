import CryptoKit
import Foundation
import Testing
@testable import IWAS

private let account = "tenant-A:account-A"
private let scope = "sandbox.app-A." + SHA256.hash(data: Data(account.utf8))
    .map { String(format: "%02x", $0) }.joined()
private let tag = scope + ".issue"

private func seededStore() async throws -> MemoryKeyStore {
    let store = MemoryKeyStore()
    let backend = IssueBackend(loseFirstRequest: false, futureExpiry: true)
    _ = try await provisioner(vault: PasspointVault(store: store), backend: backend, scope: account).issue()
    return store
}

@Test func missingInstallationKeyDoesNotMintOrReplaceIdentity() async throws {
    let store = try await seededStore()
    let bytes = try #require(try store.record(tag: tag))
    let alias = scope + ".installation"
    try store.removeEAPKey(tag: alias)
    let backend = IssueBackend()
    let sdk = try provisioner(vault: PasspointVault(store: store), backend: backend, scope: account)
    let id = try #require(try await sdk.savedEnrollmentID())
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) {
        try await sdk.enrollment(enrollmentID: id, afterRevocation: true)
    }
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) { try await sdk.issue() }
    #expect(try store.record(tag: tag) == bytes)
    #expect(try store.key(tag: alias) == nil)
    #expect(await backend.grants.isEmpty)
}

@Test func corruptRecordIsPreservedUntilValidStateReturns() async throws {
    let store = try await seededStore()
    let bytes = try #require(try store.record(tag: tag))
    let damaged = Data(bytes.prefix(bytes.count / 2))
    try store.saveRecord(damaged, tag: tag, replacing: true)
    let backend = IssueBackend()
    let sdk = try provisioner(vault: PasspointVault(store: store), backend: backend, scope: account)
    await #expect(throws: DecodingError.self) { try await sdk.savedEnrollmentID() }
    await #expect(throws: DecodingError.self) { try await sdk.issue() }
    #expect(try store.record(tag: tag) == damaged)
    try store.saveRecord(bytes, tag: tag, replacing: true)
    #expect(try await sdk.issue().enrollmentId == "enrollment-A")
    #expect(await backend.grants.isEmpty)
}

@Test func preRotationRecordRetainsScopedReceiptWithoutGrant() async throws {
    let store = try await seededStore()
    let original = try #require(try store.record(tag: tag))
    struct LegacyRecord: Codable {
        let id: UUID
        let csr: String
        let submittedAt: Date?
        let receipt: Passpoint.Issuance
    }
    let legacy = try JSONDecoder().decode(LegacyRecord.self, from: original)
    let data = try JSONEncoder().encode(legacy)
    try store.saveRecord(data, tag: tag, replacing: true)
    let backend = IssueBackend()
    let sdk = try provisioner(vault: PasspointVault(store: store), backend: backend, scope: account)
    #expect(try await sdk.savedEnrollmentID() == "enrollment-A")
    #expect(try await sdk.issue().credential.credentialId == "credential-A1")
    #expect(await backend.grants.isEmpty)
    #expect(try store.record(tag: tag) == data)
}

@Test func clockRollbackBlocksUncertainReplayUntilTimeRecovers() async throws {
    let store = MemoryKeyStore()
    let start = Date(timeIntervalSince1970: 1_800_000_000)
    let vault = PasspointVault(store: store, now: { start })
    let id = try await vault.prepareIssue(scope: scope).intent.idempotencyKey
    try await vault.markIssueSubmitted(scope: scope, id: id)
    let behind = PasspointVault(store: store, now: { start.addingTimeInterval(-1) })
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) {
        try await behind.prepareIssue(scope: scope)
    }
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) {
        try await behind.markIssueSubmitted(scope: scope, id: id)
    }
    #expect(try await vault.prepareIssue(scope: scope).intent.idempotencyKey == id)
}

@MainActor @Test func expiredReceiptNeverReachesNativeInstaller() async throws {
    let store = try await seededStore()
    let data = try #require(try store.record(tag: tag))
    var record = try JSONDecoder().decode(PasspointVault.IssueRecord.self, from: data)
    let old = try #require(record.receipt)
    record.receipt = .init(enrollmentId: old.enrollmentId, profile: old.profile,
                           credential: .init(credentialId: old.credential.credentialId,
                                             certificateChainPem: old.credential.certificateChainPem,
                                             notAfter: .distantPast), overlapEndsAt: nil)
    try store.saveRecord(JSONEncoder().encode(record), tag: tag, replacing: true)
    let backend = IssueBackend()
    let sdk = try provisioner(vault: PasspointVault(store: store), backend: backend, scope: account)
    do {
        _ = try await sdk.setupWiFi(preflight: {}) { _ in
            Issue.record("An expired credential reached the installer")
            return .applied
        }
        Issue.record("Expected expiry rejection")
    } catch let failure as PasspointSetupFailure {
        #expect(failure.underlyingError as? PasspointSetupError == .credentialExpired)
    }
    #expect(await backend.grants.isEmpty)
}
