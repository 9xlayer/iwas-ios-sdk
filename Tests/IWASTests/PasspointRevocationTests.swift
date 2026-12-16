import Foundation
import Testing
@testable import IWAS

@Test @MainActor func setupAfterRevokeUsesFreshCredentialAcrossRestart() async throws {
    let store = MemoryKeyStore()
    let backend = IssueBackend(loseFirstRequest: false, futureExpiry: true)
    let original = try provisioner(vault: PasspointVault(store: store), backend: backend)
    let first = try await original.issue()
    await backend.revoke()
    let status = try await original.enrollment(enrollmentID: first.enrollmentId, afterRevocation: true)
    #expect(status.state == .revoked)

    let reopened = try provisioner(vault: PasspointVault(store: store), backend: backend)
    let installed = try await reopened.setupWiFi(preflight: {}, install: { issuance in
        #expect(issuance.credential.credentialId == "credential-new")
        return .applied
    })
    #expect(installed.issuance.enrollmentId == "enrollment-new")
    let grants = await backend.grants
    #expect(grants.map(\.purpose) == [.issue, .status, .issue])
    #expect(grants.allSatisfy { $0.installationPublicKey == grants[0].installationPublicKey })
    let posts = await backend.requests.filter { $0.httpMethod == "POST" }
    try #require(posts.count == 2)
    #expect(posts[0].httpBody != posts[1].httpBody)
    #expect(posts[0].value(forHTTPHeaderField: "Idempotency-Key") !=
        posts[1].value(forHTTPHeaderField: "Idempotency-Key"))
}

@Test func activeStatusAndMismatchedResponseKeepCurrentReceipt() async throws {
    let backend = IssueBackend(loseFirstRequest: false)
    let client = try provisioner(vault: PasspointVault(store: MemoryKeyStore()), backend: backend)
    let first = try await client.issue()
    let active = try await client.enrollment(enrollmentID: first.enrollmentId, afterRevocation: true)
    #expect(active.state == .active)
    await backend.revoke()
    await #expect(throws: Passpoint.ClientError.self) {
        try await client.enrollment(enrollmentID: "unrelated", afterRevocation: true)
    }
    #expect(try await client.issue().enrollmentId == first.enrollmentId)
    #expect(await backend.grants.map(\.purpose) == [.issue, .status, .status])
}

@Test func lateRevocationCannotClearNewerOrUnrelatedReceipts() async throws {
    let backend = IssueBackend(loseFirstRequest: false)
    let vault = PasspointVault(store: MemoryKeyStore())
    let a = try provisioner(vault: vault, backend: backend)
    let other = IssueBackend(loseFirstRequest: false)
    let controls = try [
        provisioner(vault: vault, backend: other, scope: "account-B"),
        provisioner(vault: vault, backend: other, appId: "app-B"),
        provisioner(vault: vault, backend: other, environment: .production),
    ]
    for control in controls { _ = try await control.issue() }
    let old = try await a.issue()
    await backend.revoke()
    _ = try await a.enrollment(enrollmentID: old.enrollmentId)
    _ = try await a.enrollment(enrollmentID: old.enrollmentId, afterRevocation: true)
    let fresh = try await a.issue()
    #expect(fresh.enrollmentId != old.enrollmentId)
    _ = try await a.enrollment(enrollmentID: old.enrollmentId, afterRevocation: true)
    #expect(try await a.issue().enrollmentId == fresh.enrollmentId)
    #expect(await backend.grants.map(\.purpose) == [.issue, .manage, .status, .issue, .status])
    for control in controls {
        #expect(try await control.issue().enrollmentId == old.enrollmentId)
    }
    #expect(await other.grants.count == controls.count)
}

@Test func revocationKeepsPendingIssueAndRejectsLateCompletion() async throws {
    let store = MemoryKeyStore()
    let vault = PasspointVault(store: store)
    let scope = "pending-test"
    let initial = try await vault.prepareIssue(scope: scope)
    try await vault.discardRevokedIssue(scope: scope, enrollmentID: "enrollment-A")
    let pending = try await vault.prepareIssue(scope: scope)
    #expect(initial.intent.idempotencyKey == pending.intent.idempotencyKey)
    let backend = IssueBackend(loseFirstRequest: false)
    let client = try provisioner(vault: vault, backend: backend)
    let receipt = try await client.issue()
    let id = initial.intent.idempotencyKey
    try await vault.completeIssue(scope: scope, id: id, receipt: receipt)
    try await vault.discardRevokedIssue(scope: scope, enrollmentID: receipt.enrollmentId)
    #expect(try store.key(tag: scope + ".eap." + id.uuidString) == nil)
    #expect(try store.record(tag: scope + ".issue") == nil)
    let next = try await vault.prepareIssue(scope: scope)
    #expect(next.intent.idempotencyKey != id)
    #expect(next.identity.publicKey == initial.identity.publicKey)
    await #expect(throws: PasspointProvisioner.Error.invalidRecord) {
        try await vault.completeIssue(scope: scope, id: id, receipt: receipt)
    }
}
