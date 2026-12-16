import CryptoKit
import Foundation
import Security

actor PasspointVault {
    static let shared = PasspointVault(store: PasspointKeychain())
    static let receiptWindow: TimeInterval = 24 * 60 * 60

    struct Identity: Sendable {
        let publicKey: PasspointInstallationPublicKey
        let signer: PasspointProofSigner
    }

    struct PreparedIssue: Sendable {
        let intent: Passpoint.CredentialIntent
        let identity: Identity
        let receipt: Passpoint.Issuance?
        var replacement: Passpoint.RenewalIssuance?
    }

    struct IssueRecord: Codable {
        let id: UUID
        let csr: String
        var submittedAt: Date?
        var receipt: Passpoint.Issuance?
        var rotation: Rotation?
        var purpose: String?
        var transfer: Transfer?
        var installation: String?
        var outgoing: String?
        var selected: String?
        var replacement: Passpoint.RenewalIssuance?
    }

    let store: any PasspointKeyStore
    let now: @Sendable () -> Date

    init(store: any PasspointKeyStore, now: @escaping @Sendable () -> Date = { Date() }) {
        self.store = store
        self.now = now
    }

    func prepareIssue(scope: String, legacyScope: String? = nil,
                      purpose: PasspointProvisioner.GrantRequest.Purpose = .issue, transfer: Transfer? = nil,
                      selected: String? = nil) throws -> PreparedIssue {
        let recordTag = scope + ".issue"
        if let data = try store.record(tag: recordTag) {
            let record = try JSONDecoder().decode(IssueRecord.self, from: data)
            let reuse = purpose == .issue && record.receipt != nil
            guard record.outgoing == nil, record.selected == selected,
                  reuse || ((record.purpose ?? "issue") == purpose.rawValue && record.transfer == transfer) else {
                throw PasspointProvisioner.Error.reconciliationRequired
            }
            if let source = record.transfer, record.receipt != nil { try finishTransfer(source, target: scope) }
            if let result = record.replacement { try checkReplace(result) }
            try requireRetryWindow(record)
            guard try store.key(tag: eapTag(scope, record.id)) != nil else {
                throw PasspointProvisioner.Error.reconciliationRequired
            }
            return PreparedIssue(intent: .init(idempotencyKey: record.id, csrPEM: record.csr),
                                 identity: try existingIdentity(scope: scope), receipt: record.receipt, replacement: record.replacement)
        }
        if let legacyScope, try store.record(tag: legacyScope + ".issue") != nil {
            throw PasspointProvisioner.Error.reconciliationRequired
        }

        let identity: Identity
        var installation: String?
        if let transfer {
            let previous = try requireSource(transfer, target: scope)
            installation = previous.installation ?? installationTag(transfer.source)
            identity = try existingIdentity(scope: transfer.source)
        } else {
            identity = try self.identity(for: loadOrCreateKey(tag: installationTag(scope)), tag: installationTag(scope))
        }
        let id = UUID()
        let eap = PasspointDeviceKey(reference: try store.createEAPKey(tag: eapTag(scope, id)))
        let csr = try PasspointCSR.make(publicKey: eap.publicKeyBytes(), sign: eap.sign)
        let record = IssueRecord(id: id, csr: csr, purpose: purpose.rawValue,
                                 transfer: transfer, installation: installation, selected: selected)
        try store.saveRecord(JSONEncoder().encode(record), tag: recordTag, replacing: false)
        return PreparedIssue(intent: .init(idempotencyKey: id, csrPEM: csr), identity: identity, receipt: nil)
    }

    func discoveryIdentity(_ scope: String) throws -> Identity {
        if try readIssue(scope) != nil { return try existingIdentity(scope: scope) }
        let tag = installationTag(scope)
        return try identity(for: loadOrCreateKey(tag: tag), tag: tag)
    }

    func markIssueSubmitted(scope: String, id: UUID) throws {
        let tag = scope + ".issue"
        guard let data = try store.record(tag: tag) else { throw PasspointProvisioner.Error.invalidRecord }
        var record = try JSONDecoder().decode(IssueRecord.self, from: data)
        guard record.id == id else { throw PasspointProvisioner.Error.invalidRecord }
        try requireRetryWindow(record)
        guard record.outgoing == nil else { throw PasspointProvisioner.Error.reconciliationRequired }
        if let transfer = record.transfer, record.receipt == nil { try fenceSource(transfer, target: scope) }
        if record.submittedAt == nil && record.receipt == nil {
            record.submittedAt = now()
            try store.saveRecord(JSONEncoder().encode(record), tag: tag, replacing: true)
        }
    }

    private func requireRetryWindow(_ record: IssueRecord) throws {
        if record.receipt == nil, let submittedAt = record.submittedAt,
           !(0..<Self.receiptWindow).contains(now().timeIntervalSince(submittedAt)) {
            throw PasspointProvisioner.Error.reconciliationRequired
        }
    }

    func completeIssue(scope: String, id: UUID, receipt: Passpoint.Issuance) throws {
        let tag = scope + ".issue"
        guard let data = try store.record(tag: tag) else { throw PasspointProvisioner.Error.invalidRecord }
        var record = try JSONDecoder().decode(IssueRecord.self, from: data)
        guard record.id == id else { throw PasspointProvisioner.Error.invalidRecord }
        guard record.outgoing == nil, record.transfer?.enrollmentID != receipt.enrollmentId else {
            throw PasspointProvisioner.Error.invalidRecord
        }
        record.receipt = receipt
        try store.saveRecord(JSONEncoder().encode(record), tag: tag, replacing: true)
        if let transfer = record.transfer { try finishTransfer(transfer, target: scope) }
    }

    func discardRevokedIssue(scope: String, enrollmentID: String, completingSwitch: Bool = false) throws {
        // Re-read inside the actor. The status request may predate a new issuance.
        let tag = scope + ".issue"
        guard let data = try store.record(tag: tag) else { return }
        let record = try JSONDecoder().decode(IssueRecord.self, from: data)
        guard (record.receipt?.enrollmentId ?? record.selected) == enrollmentID else { return }
        guard record.outgoing == nil || completingSwitch else { return }
        try rememberStatusKey(record, scope: scope, enrollmentID: enrollmentID)
        // If record deletion fails, prepareIssue rejects a receipt with a missing key.
        // The installation key remains available for repeated status reads.
        if let pending = record.rotation {
            try store.removeEAPKey(tag: eapTag(scope, pending.id))
        }
        try store.removeRevokedIssue(recordTag: tag, eapKeyTag: eapTag(scope, record.id))
    }

    func eapPublicKey(scope: String, issuance: Passpoint.Issuance) throws -> Data {
        guard let data = try store.record(tag: scope + ".issue"),
              let record = try? JSONDecoder().decode(IssueRecord.self, from: data),
              record.outgoing == nil, (record.receipt?.enrollmentId ?? record.selected) == issuance.enrollmentId else {
            throw PasspointSetupError.identityUnavailable
        }
        let keyID: UUID
        if let restored = record.replacement, restored.credential.credentialId == issuance.credential.credentialId {
            try checkReplace(restored)
            keyID = record.id
        } else if let pending = record.rotation, pending.replacement?.credential.credentialId == issuance.credential.credentialId {
            keyID = pending.id
        } else if record.receipt?.credential.credentialId == issuance.credential.credentialId {
            keyID = record.id
        } else { throw PasspointSetupError.identityUnavailable }
        guard let key = try store.key(tag: eapTag(scope, keyID)) else {
            throw PasspointSetupError.identityUnavailable
        }
        return try PasspointDeviceKey(reference: key).publicKeyBytes()
    }

    func existingIdentity(scope: String, statusID: String? = nil) throws -> Identity {
        let record = try readIssue(scope)
        let archived = try statusID.flatMap { try store.record(tag: statusTag(scope, $0)) }
        let alias = archived.map { String(decoding: $0, as: UTF8.self) } ?? record?.installation ?? installationTag(scope)
        guard let key = try store.key(tag: alias) else {
            throw PasspointProvisioner.Error.reconciliationRequired
        }
        return try identity(for: key, tag: alias)
    }

    private func identity(for reference: SecKey, tag: String) throws -> Identity {
        let key = PasspointDeviceKey(reference: reference)
        let publicKey = PasspointInstallationPublicKey(
            try P256.Signing.PublicKey(x963Representation: key.publicKeyBytes())
        )
        let signer = PasspointProofSigner.es256(publicKey: publicKey) { message in
            try await self.signInstallation(message, tag: tag)
        }
        return Identity(publicKey: publicKey, signer: signer)
    }

    private func signInstallation(_ message: Data, tag: String) throws -> Data {
        guard let reference = try store.key(tag: tag) else {
            throw PasspointProvisioner.Error.reconciliationRequired
        }
        let signature = try PasspointDeviceKey(reference: reference).sign(message)
        return try P256.Signing.ECDSASignature(derRepresentation: signature).rawRepresentation
    }

    private func loadOrCreateKey(tag: String) throws -> SecKey {
        if let key = try store.key(tag: tag) { return key }
        return try store.createKey(tag: tag)
    }

    private func installationTag(_ scope: String) -> String { scope + ".installation" }

    func eapTag(_ scope: String, _ id: UUID) -> String { scope + ".eap." + id.uuidString }
}
