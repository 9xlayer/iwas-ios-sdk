import Security
import CryptoKit
import SwiftUI

private enum Failure: Error { case mismatch, unexpectedGrant, lostResponse }
private let appID = "app-A"
private let files = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
private func digest(_ value: String) -> String {
    SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
}

private func require(_ condition: Bool, line: Int = #line) throws {
    if !condition { throw CheckFailure(line: line) }
}
private struct CheckFailure: Error { let line: Int }

private func client(_ account: String, allowGrant: Bool = false, vault: PasspointVault = .shared) throws -> PasspointProvisioner {
    let grant: PasspointProvisioner.GrantProvider = { request in
        guard allowGrant, request.purpose == .issue else { throw Failure.unexpectedGrant }
        return "fixture"
    }
    let transport: PasspointClient.Transport = { request in
        guard let url = request.url, let key = request.value(forHTTPHeaderField: "Idempotency-Key"),
              let data = request.httpBody,
              let fields = try JSONSerialization.jsonObject(with: data) as? [String: String],
              let csr = fields["csrPem"],
              let response = HTTPURLResponse(url: url, statusCode: 201, httpVersion: nil, headerFields: nil)
        else { throw Failure.mismatch }
        if account == "interrupted" {
            let file = files.appendingPathComponent("intent-digest")
            let hash = Data(digest(key + ":" + csr).utf8)
            #if SCOPED
            try hash.write(to: file, options: .atomic)
            throw Failure.lostResponse
            #else
            try require(Data(contentsOf: file) == hash)
            #endif
        }
        let receipt = Bundle.main.bundleURL.appendingPathComponent("issuance.json")
        return (try Data(contentsOf: receipt), response)
    }
    #if PREVIEW
    return try PasspointProvisioner(environment: .sandbox, accountScope: account,
                                   grantProvider: grant, vault: vault, transport: transport)
    #else
    return try PasspointProvisioner(environment: .sandbox, appId: appID, accountScope: account,
                                   grantProvider: grant, vault: vault, transport: transport)
    #endif
}

#if CURRENT
/// Reject only the commit of the resumed receipt. Reads still exercise Simulator Keychain.
private struct ReadOnlyStore: PasspointKeyStore {
    enum WriteFailure: Error { case blocked }
    let base = PasspointKeychain()
    func record(tag: String) throws -> Data? { try base.record(tag: tag) }
    func key(tag: String) throws -> SecKey? { try base.key(tag: tag) }
    func saveRecord(_ data: Data, tag: String, replacing: Bool) throws {
        guard replacing else { throw Failure.mismatch }
        throw WriteFailure.blocked
    }
    func createKey(tag: String) throws -> SecKey { throw Failure.mismatch }
    func removeEAPKey(tag: String) throws { throw Failure.mismatch }
    func removeRevokedIssue(recordTag: String, eapKeyTag: String) throws { throw Failure.mismatch }
}
#endif

private func verify() async throws {
    let store = PasspointKeychain()
    let enforcement = Enforcement(app: appID, scope: "outgoing")
    try require(Enforcement(app: appID, scope: "incoming").id == nil)
    try require(Enforcement(app: "other", scope: "outgoing").id == nil)
    #if PREVIEW
    try require(enforcement.id == nil)
    enforcement.remember("revoked-A")
    #endif
    try require(enforcement.id == "revoked-A")
    try require(enforcement.actionable(nil) == nil)
    try require(enforcement.actionable("revoked-A") == nil)
    try require(enforcement.actionable("fresh-A") == "fresh-A")
    let legacy = "sandbox." + digest("legacy") + ".issue"
    let scope = "sandbox." + appID + "." + digest("saved")
    let tag = scope + ".issue"
    #if PREVIEW
    try require(try await client("legacy", allowGrant: true).issue().enrollmentId == "enrollment-A")
    try require(try store.record(tag: legacy) != nil)
    #elseif SCOPED
    try require(try await client("saved", allowGrant: true).issue().credential.credentialId == "credential-A1")
    try require(try store.record(tag: tag) != nil)
    do {
        _ = try await client("interrupted", allowGrant: true).issue()
        throw Failure.mismatch
    } catch Failure.lostResponse {}
    #else
    guard let unscoped = try store.record(tag: legacy), let bytes = try store.record(tag: tag)
    else { throw Failure.mismatch }
    try require(try await client("legacy").savedEnrollmentID() == nil)
    do {
        _ = try await client("legacy").issue()
        throw Failure.mismatch
    } catch PasspointProvisioner.Error.reconciliationRequired {}
    try require(try store.record(tag: legacy) == unscoped)
    try require(try await client("empty").savedEnrollmentID() == nil)
    try require(try await client("saved").savedEnrollmentID() == "enrollment-A")
    try require(try await client("saved").issue().credential.credentialId == "credential-A1")
    try require(try store.record(tag: tag) == bytes)
    let broken = Data(bytes.prefix(bytes.count / 2))
    try store.saveRecord(broken, tag: tag, replacing: true)
    do {
        _ = try await client("saved").issue()
        throw Failure.mismatch
    } catch is DecodingError {}
    try require(try store.record(tag: tag) == broken)
    try store.saveRecord(bytes, tag: tag, replacing: true)
    try require(try await client("saved").issue().enrollmentId == "enrollment-A")
    let record = try JSONDecoder().decode(PasspointVault.IssueRecord.self, from: bytes)
    let eap = scope + ".eap." + record.id.uuidString
    try store.removeEAPKey(tag: eap)
    do {
        _ = try await client("saved").issue()
        throw Failure.mismatch
    } catch PasspointProvisioner.Error.reconciliationRequired {}
    try require(try store.key(tag: eap) == nil)
    try require(try store.record(tag: tag) == bytes)
    let pendingTag = "sandbox." + appID + "." + digest("interrupted") + ".issue"
    guard let before = try store.record(tag: pendingTag) else { throw Failure.mismatch }
    do {
        let readOnly = PasspointVault(store: ReadOnlyStore())
        _ = try await client("interrupted", allowGrant: true, vault: readOnly).issue()
        throw Failure.mismatch
    } catch ReadOnlyStore.WriteFailure.blocked {}
    try require(try store.record(tag: pendingTag) == before)
    try require(try await client("interrupted", allowGrant: true).issue().enrollmentId == "enrollment-A")
    try require(try await client("interrupted").issue().credential.credentialId == "credential-A1")

    // Remove only the three records and keys created under this random test bundle.
    for entry in [legacy, tag, pendingTag] {
        let prefix = String(entry.dropLast(".issue".count))
        guard let data = try store.record(tag: entry) else { throw Failure.mismatch }
        let id = try JSONDecoder().decode(PasspointVault.IssueRecord.self, from: data).id
        let key = prefix + ".eap." + id.uuidString
        try store.removeRevokedIssue(recordTag: entry, eapKeyTag: key)
        try store.removeEAPKey(tag: prefix + ".installation")
        try require(try store.record(tag: entry) == nil)
        try require(try store.key(tag: key) == nil)
        try require(try store.key(tag: prefix + ".installation") == nil)
    }
    #endif
}

@main
struct UpgradeApp: App {
    var body: some Scene {
        WindowGroup {
            Text("Offline upgrade check").task {
                let outcome: String
                do {
                    try await verify()
                    outcome = "PASS"
                } catch let error as PasspointProvisioner.Error {
                    outcome = "FAIL \(error)"
                } catch let error as CheckFailure {
                    outcome = "FAIL line \(error.line)"
                } catch {
                    outcome = "FAIL \(type(of: error))"
                }
                do {
                    try outcome.write(to: files.appendingPathComponent("result"), atomically: true, encoding: .utf8)
                } catch {
                    assertionFailure("Could not persist the probe result")
                }
            }
        }
    }
}
