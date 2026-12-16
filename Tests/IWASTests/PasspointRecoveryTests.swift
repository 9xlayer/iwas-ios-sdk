import Foundation
import Testing
@testable import IWAS

private actor RecoveryServer {
    var grants: [PasspointProvisioner.GrantRequest] = []
    var add: [URLRequest] = []
    var switches: [URLRequest] = []

    func grant(_ request: PasspointProvisioner.GrantRequest) -> String {
        grants.append(request)
        return "grant-\(grants.count)"
    }

    func send(_ request: URLRequest) throws -> (Data, HTTPURLResponse) {
        let url = try #require(request.url)
        let switching = url.path.hasSuffix("/switch-account")
        if switching {
            switches.append(request)
            if switches.count == 1 { throw URLError(.networkConnectionLost) }
        } else {
            try #require(url.path.hasSuffix("/recovery-add"))
            add.append(request)
            if add.count == 1 { throw URLError(.timedOut) }
        }
        let file = try #require(Bundle.module.url(forResource: "issuance", withExtension: "json", subdirectory: "Fixtures"))
        var json = try String(contentsOf: file, encoding: .utf8)
        if switching {
            json = json.replacingOccurrences(of: "enrollment-A", with: "target")
                .replacingOccurrences(of: "credential-A1", with: "credential-new")
        }
        return (Data(json.utf8), try #require(HTTPURLResponse(url: url, statusCode: switching ? 200 : 201,
                                                             httpVersion: nil, headerFields: nil)))
    }
}

@Test func addAndSwitchResumeOnlyTheirOwnIntentAfterLostResponse() async throws {
    let store = MemoryKeyStore()
    let server = RecoveryServer()
    func client(_ account: String, app: String = "test") throws -> PasspointProvisioner {
        try PasspointProvisioner(environment: .sandbox, appId: app, accountScope: account,
            grantProvider: { await server.grant($0) }, vault: PasspointVault(store: store),
            transport: { try await server.send($0) })
    }
    let old = try client("old")
    await #expect(throws: URLError.self) { try await old.addInstallation() }
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) { try await old.issue() }
    #expect(try await client("old").savedEnrollmentID() == nil)
    let first = try await client("old").addInstallation()
    let id = first.enrollmentId
    #expect(try await client("old").savedEnrollmentID() == id)
    #expect(try await client("old", app: "other").savedEnrollmentID() == nil)
    #expect(try await client("new").savedEnrollmentID() == nil)
    #expect(try await old.issue().enrollmentId == id)
    let target = try client("new")
    await #expect(throws: PasspointProvisioner.Error.invalidAccountScope) {
        try await target.switchAccount(from: old, enrollmentID: id, confirmed: false)
    }
    await #expect(throws: PasspointProvisioner.Error.invalidAccountScope) {
        try await old.switchAccount(from: old, enrollmentID: id, confirmed: true)
    }
    await #expect(throws: PasspointProvisioner.Error.invalidAccountScope) {
        try await client("other", app: "other").switchAccount(from: old, enrollmentID: id, confirmed: true)
    }
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) {
        try await target.switchAccount(from: old, enrollmentID: "unrelated", confirmed: true)
    }
    await #expect(throws: URLError.self) {
        try await target.switchAccount(from: old, enrollmentID: id, confirmed: true)
    }
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) { try await old.issue() }
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) { try await target.issue() }
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) {
        try await client("unrelated").switchAccount(from: old, enrollmentID: id, confirmed: true)
    }
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) {
        try await old.savedEnrollmentID()
    }
    let next = try await client("new").switchAccount(from: old, enrollmentID: id, confirmed: true)
    #expect(next.enrollmentId == "target")
    #expect(try await old.savedEnrollmentID() == nil)
    #expect(try await client("new").savedEnrollmentID() == "target")
    #expect(try await target.issue().enrollmentId == next.enrollmentId)
    #expect(try await target.switchAccount(from: old, enrollmentID: id, confirmed: true).enrollmentId == "target")
    let grants = await server.grants
    #expect(grants.map(\.purpose) == [.recoveryAdd, .recoveryAdd, .accountSwitch, .accountSwitch])
    #expect(grants.allSatisfy { $0.installationPublicKey == grants.first?.installationPublicKey })
    #expect(grants.map(\.enrollmentID) == [nil, nil, id, id])
    let adds = await server.add
    let switches = await server.switches
    for requests in [adds, switches] {
        try #require(requests.count == 2)
        let key = try #require(requests[0].value(forHTTPHeaderField: "Idempotency-Key"))
        #expect(requests[1].value(forHTTPHeaderField: "Idempotency-Key") == key)
        #expect(requests[0].httpBody == requests[1].httpBody)
    }
    #expect(adds.first?.httpBody != switches.first?.httpBody)
}

@Test(arguments: ["EXPIRED", "CANCELLED", "PROMOTED", "REVOKED"])
func replaceKeepsSelectionUntilMatchingStatus(terminal: String) async throws {
    let store = MemoryKeyStore()
    let vault = PasspointVault(store: store, now: { Date(timeIntervalSince1970: 1_780_000_000) })
    let scope = "restore"
    let id = "enrollment-A"
    let discovery = try await vault.discoveryIdentity(scope)
    let intent = try await vault.prepareIssue(scope: scope, purpose: .recoveryReplace, selected: id)
    #expect(intent.identity.publicKey == discovery.publicKey)
    try await vault.markIssueSubmitted(scope: scope, id: intent.intent.idempotencyKey)
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) {
        try await vault.prepareIssue(scope: scope, purpose: .recoveryReplace, selected: "wrong")
    }
    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601
    func json(_ name: String) throws -> String {
        let file = try #require(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures"))
        return try String(contentsOf: file, encoding: .utf8).replacingOccurrences(of: ".123Z", with: "Z")
    }
    let result = try decoder.decode(Passpoint.RenewalIssuance.self, from: Data(json("renewal-issuance").utf8))
    try await vault.finishReplace(scope, intent.intent.idempotencyKey, result)
    #expect(try await PasspointVault(store: store).savedEnrollmentID(scope) == id)
    let staged = try await vault.pendingReplace(scope)
    #expect(staged?.credential.credentialId == result.credential.credentialId)
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) {
        try await vault.prepareIssue(scope: scope)
    }
    if terminal == "REVOKED" {
        try await vault.discardRevokedIssue(scope: scope, enrollmentID: id)
    } else {
        var state = try json("enrollment-promoted")
        if terminal != "PROMOTED" {
            state = state.replacingOccurrences(of: "PROMOTED", with: terminal)
                .replacingOccurrences(of: "\"activeCredentialId\": \"credential-A2\"", with: "\"activeCredentialId\": \"credential-A1\"")
        }
        try await vault.reconcile(scope, decoder.decode(Passpoint.Enrollment.self, from: Data(state.utf8)))
    }
    #expect(try await vault.savedEnrollmentID(scope) == (terminal == "PROMOTED" ? id : nil))
    let record = try await vault.readIssue(scope)
    if terminal == "PROMOTED" {
        #expect(record?.receipt?.credential.credentialId == result.credential.credentialId)
        #expect(record?.selected == nil)
    } else {
        #expect(record == nil)
        #expect(try store.key(tag: scope + ".eap." + intent.intent.idempotencyKey.uuidString) == nil)
    }
}
