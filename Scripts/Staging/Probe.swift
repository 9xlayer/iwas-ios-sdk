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
    for _ in 0..<1900 {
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
        try await register(sdk.issue())
    }

    func register(_ r: Passpoint.Issuance) async throws -> Passpoint.Issuance {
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
        do {
            _ = try await sdk.renewCredential(enrollmentID: r.enrollmentId)
            throw Failure.mismatch
        } catch let failure as Passpoint.HTTPFailure {
            try verify(failure.status == 409 && failure.code == "RENEW_NOT_DUE")
            let retained = try await PasspointVault.shared.installationReceipt(scope, r)
            try verify(retained.credential.credentialId == r.credential.credentialId)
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
    let checkpoint = folder.appendingPathComponent("restart")
    let previous = try? String(contentsOf: checkpoint, encoding: .utf8)
    let account = previous ?? UUID().uuidString
    let a = try await Tenant("a", app: exchange("a", "app"), account: account)
    let b = try await Tenant("b", app: exchange("b", "app"), account: account)
    let added = try Tenant("added", app: a.app, account: account + "-installation")
    let incoming = try Tenant("incoming", app: a.app, account: account + "-new")
    let restored = try Tenant("restored", app: a.app, account: account + "-restored")
    defer {
        for tenant in [a, b, added, incoming, restored] {
            try? PasspointKeychain().removeRevokedIssue(recordTag: tenant.scope + ".issue",
                                                        eapKeyTag: tenant.scope + ".installation")
        }
    }
    if previous != nil {
        guard let id = try await restored.sdk.savedEnrollmentID(),
              let peer = try await b.sdk.savedEnrollmentID() else { throw Failure.mismatch }
        try verify(id != peer)
        let empty = try Tenant("a", app: a.app, account: UUID().uuidString)
        try verify(try await empty.sdk.savedEnrollmentID() == nil)
        let monitor = await PasspointLifecycle(provisioner: restored.sdk, enrollmentID: id)
        let pending = try await monitor.refresh()
        try verify(pending.network == .pendingEAP && !pending.stale)
        let receipt = try await PasspointVault.shared.pendingReplace(restored.scope)
        try verify(receipt != nil && receipt?.credential.credentialId == pending.enrollment?.pendingCredentialId)
        let peerState = try await b.sdk.enrollment(enrollmentID: peer, afterRevocation: true)
        try verify(peerState.state == .active && peerState.activeCredentialId != nil)
        _ = try await exchange("restored", "revoke", id)
        let revoked = try await monitor.refresh()
        try verify(revoked.enrollment?.state == .revoked && revoked.network != .pendingEAP)
        try verify(try await restored.sdk.savedEnrollmentID() == nil)
        _ = try await exchange("b", "revoke", peer)
        let final = try await b.sdk.enrollment(enrollmentID: peer, afterRevocation: true)
        try verify(final.state == .revoked && final.activeCredentialId == nil)
        try verify(try await b.sdk.savedEnrollmentID() == nil)
        return
    }
    let first = try await a.issue()
    let other = try await b.issue()
    try verify(first.profile.homeSp != other.profile.homeSp && first.credential.credentialId != other.credential.credentialId)
    try verify(first.profile.trustAnchorsPem == other.profile.trustAnchorsPem && !first.profile.trustAnchorsPem.isEmpty)
    _ = try await exchange("a", "isolation")
    try await a.renewal(first)
    _ = try await exchange("a", "earlyRenewalPassed")
    let extra = try await added.register(added.sdk.addInstallation())
    try verify(extra.enrollmentId != first.enrollmentId && extra.profile.homeSp == first.profile.homeSp)
    try await a.active(first)
    let switched = try await incoming.register(incoming.sdk.switchAccount(
        from: added.sdk, enrollmentID: extra.enrollmentId, confirmed: true
    ))
    try verify(switched.enrollmentId != extra.enrollmentId && switched.credential.credentialId != extra.credential.credentialId)
    let replay = try await incoming.sdk.switchAccount(from: added.sdk, enrollmentID: extra.enrollmentId, confirmed: true)
    try verify(replay.enrollmentId == switched.enrollmentId)
    let old = try await added.sdk.enrollment(enrollmentID: extra.enrollmentId, afterRevocation: true)
    try verify(old.state == .revoked && old.activeCredentialId == nil)
    _ = try await exchange("added", "switched", extra.enrollmentId)
    try await a.active(first)
    try await b.active(other)
    try await incoming.revoke(switched)
    let repeated = try await incoming.sdk.enrollment(enrollmentID: switched.enrollmentId, afterRevocation: true)
    try verify(repeated.state == .revoked)
    try await a.revoke(first)
    try await b.active(other)
    let fresh = try await a.issue()
    try verify(fresh.enrollmentId != first.enrollmentId && fresh.credential.credentialId != first.credential.credentialId)
    let list = try await restored.sdk.recoveryCandidates()
    try verify(list.items.map(\.enrollmentId) == [fresh.enrollmentId])
    let selected = fresh.enrollmentId
    let recovery = try await restored.sdk.replaceInstallation(enrollmentID: selected)
    _ = try await exchange("restored", "replaced", selected)
    let repeatedRecovery = try await restored.sdk.replaceInstallation(enrollmentID: selected)
    try verify(recovery.renewal.operationId == repeatedRecovery.renewal.operationId)
    let state = try await restored.sdk.enrollment(enrollmentID: selected)
    try verify(state.activeCredentialId == fresh.credential.credentialId)
    try verify(state.pendingCredentialId == recovery.credential.credentialId)
    try verify(state.latestRenewal?.state == .pendingEAP)
    try verify(state.latestRenewal?.operationId == recovery.renewal.operationId)
    try await b.active(other)
    try account.write(to: checkpoint, atomically: true, encoding: .utf8)
    _ = try await exchange("restored", "restart", selected)
    throw Failure.mismatch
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
