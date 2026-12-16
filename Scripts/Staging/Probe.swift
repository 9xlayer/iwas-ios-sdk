@testable import IWAS
import CryptoKit
import Foundation
import Security
import SwiftUI

#if !targetEnvironment(simulator)
#error("This probe runs only on iOS Simulator")
#endif

private enum Failure: Error { case mismatch, timeout, rejected }

private func verify(_ value: Bool) throws {
    if !value { throw Failure.mismatch }
}

private let folder = URL.documentsDirectory
private struct Request: Encodable {
    let tenant: String
    let action: String
    let id: String?
    let key: PasspointInstallationPublicKey?
}

private func exchange(_ tenant: String, _ action: String, _ id: String? = nil,
                      _ key: PasspointInstallationPublicKey? = nil) async throws -> String {
    let name = UUID().uuidString
    let request = Request(tenant: tenant, action: action, id: id, key: key)
    try JSONEncoder().encode(request).write(to: folder.appendingPathComponent(name + ".request"), options: .atomic)
    let reply = folder.appendingPathComponent(name + ".reply")
    for _ in 0..<400 {
        if let token = try? String(contentsOf: reply, encoding: .utf8) {
            try FileManager.default.removeItem(at: reply)
            if token.isEmpty { throw Failure.rejected }
            return token
        }
        try await Task.sleep(for: .milliseconds(100))
    }
    throw Failure.timeout
}

private struct Tenant {
    let name: String
    let app: String
    let account: String
    let scope: String
    let sdk: PasspointProvisioner

    init(_ name: String, app: String, account: String) throws {
        self.name = name
        self.app = app
        self.account = account
        let digest = SHA256.hash(data: Data(account.utf8)).map { String(format: "%02x", $0) }.joined()
        scope = "sandbox.\(app).\(digest)"
        sdk = try PasspointProvisioner(environment: .sandbox, appId: app, accountScope: account) { request in
            try await exchange(name, request.purpose.rawValue, request.enrollmentID, request.installationPublicKey)
        }
    }

    func issue() async throws -> Passpoint.Issuance {
        let r = try await sdk.issue()
        _ = try await exchange(name, "register", r.enrollmentId)
        let again = try await Tenant(name, app: app, account: account).sdk.issue()
        try verify(again.enrollmentId == r.enrollmentId && again.credential.credentialId == r.credential.credentialId)
        try verify(r.profile.homeSp == r.profile.naiRealm && r.profile.homeSp.hasSuffix(".wifi.sandbox.getiwas.com"))
        try verify(r.profile.trustedServerNames == ["eap.sandbox.getiwas.com"])
        let pub = try await PasspointVault.shared.eapPublicKey(scope: scope, issuance: r)
        guard let pem = r.credential.certificateChainPem.first,
              let bytes = Data(base64Encoded: pem.split(separator: "\n").filter { !$0.hasPrefix("-") }.joined()),
              let leaf = SecCertificateCreateWithData(nil, bytes as CFData),
              let key = SecCertificateCopyKey(leaf) else { throw Failure.mismatch }
        try verify(try PasspointDeviceKey(reference: key).publicKeyBytes() == pub)
        try await active(r)
        return r
    }

    func active(_ r: Passpoint.Issuance) async throws {
        let state = try await sdk.enrollment(enrollmentID: r.enrollmentId)
        try verify(state.state == .active && state.activeCredentialId == r.credential.credentialId &&
                   state.pendingCredentialId == nil)
    }

    func renewal(_ r: Passpoint.Issuance) async throws {
        let identity = try await PasspointVault.shared.existingIdentity(scope: scope)
        let token = try await exchange(name, "manage", r.enrollmentId, identity.publicKey)
        let client = PasspointClient(environment: .sandbox, appId: app, signer: identity.signer)
        let replacement = P256.Signing.PrivateKey()
        let csr = try PasspointCSR.make(publicKey: replacement.publicKey.x963Representation) {
            try replacement.signature(for: $0).derRepresentation
        }
        let intent = Passpoint.CredentialIntent(idempotencyKey: UUID(), csrPEM: csr)
        do {
            _ = try await client.renewCredential(enrollmentID: r.enrollmentId, grant: token, intent: intent)
            throw Failure.mismatch
        } catch let failure as Passpoint.HTTPFailure {
            try verify(failure.code == "RENEW_NOT_DUE")
        }
        try await active(r)
    }

    func revoke(_ r: Passpoint.Issuance) async throws {
        _ = try await exchange(name, "revoke", r.enrollmentId)
        let status = try await sdk.enrollment(enrollmentID: r.enrollmentId, afterRevocation: true)
        try verify(status.state == .revoked && status.activeCredentialId == nil)
        try verify(try PasspointKeychain().record(tag: scope + ".issue") == nil)
    }
}

private func run() async throws {
    let account = UUID().uuidString
    let a = try await Tenant("a", app: exchange("a", "app"), account: account)
    let b = try await Tenant("b", app: exchange("b", "app"), account: account)
    defer {
        for tenant in [a, b] {
            try? PasspointKeychain().removeRevokedIssue(recordTag: tenant.scope + ".issue",
                                                        eapKeyTag: tenant.scope + ".installation")
        }
    }
    let first = try await a.issue()
    let other = try await b.issue()
    try verify(first.profile.homeSp != other.profile.homeSp && first.credential.credentialId != other.credential.credentialId)
    try verify(first.profile.trustAnchorsPem == other.profile.trustAnchorsPem && !first.profile.trustAnchorsPem.isEmpty)
    _ = try await exchange("a", "isolation")
    try await a.renewal(first)
    _ = try await exchange("a", "earlyRenewalPassed")
    try await a.revoke(first)
    try await b.active(other)
    let fresh = try await a.issue()
    try verify(fresh.enrollmentId != first.enrollmentId && fresh.credential.credentialId != first.credential.credentialId)
    try await a.revoke(fresh)
    try await b.revoke(other)
}

@main struct Probe: App {
    var body: some Scene {
        WindowGroup {
            Text("IWAS Sandbox regression").task {
                let result: String
                do {
                    try await run()
                    result = "PASS"
                } catch let error as Passpoint.HTTPFailure {
                    result = "HTTP \(error.status) \(error.code ?? "unknown")"
                } catch {
                    result = "FAIL \(type(of: error))"
                }
                try? result.write(to: folder.appendingPathComponent("result"), atomically: true, encoding: .utf8)
            }
        }
    }
}
