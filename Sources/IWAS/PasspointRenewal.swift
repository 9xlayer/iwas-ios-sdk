import Foundation

extension PasspointVault {
    struct Rotation: Codable, Sendable {
        let id: UUID
        let csr: String
        var submittedAt: Date?
        var replacement: Passpoint.RenewalIssuance?

        var intent: Passpoint.CredentialIntent {
            .init(idempotencyKey: id, csrPEM: csr)
        }
    }

    private func current(_ scope: String, _ enrollmentID: String) throws -> IssueRecord {
        guard let data = try store.record(tag: scope + ".issue") else {
            throw PasspointProvisioner.Error.reconciliationRequired
        }
        let record = try JSONDecoder().decode(IssueRecord.self, from: data)
        guard record.outgoing == nil, record.receipt?.enrollmentId == enrollmentID else {
            throw PasspointProvisioner.Error.reconciliationRequired
        }
        return record
    }

    private func save(_ record: IssueRecord, _ scope: String) throws {
        try store.saveRecord(JSONEncoder().encode(record), tag: scope + ".issue", replacing: true)
    }

    func prepareRenewal(_ scope: String, _ enrollmentID: String) throws -> Rotation {
        var record = try current(scope, enrollmentID)
        if let rotation = record.rotation {
            try checkRotation(rotation, scope)
            return rotation
        }
        let id = UUID()
        let key = PasspointDeviceKey(reference: try store.createEAPKey(tag: eapTag(scope, id)))
        let csr = try PasspointCSR.make(publicKey: key.publicKeyBytes(), sign: key.sign)
        let rotation = Rotation(id: id, csr: csr)
        record.rotation = rotation
        try save(record, scope)
        return rotation
    }

    private func checkRotation(_ rotation: Rotation, _ scope: String) throws {
        guard try store.key(tag: eapTag(scope, rotation.id)) != nil else {
            throw PasspointProvisioner.Error.reconciliationRequired
        }
        if let response = rotation.replacement {
            guard response.renewal.overlapEndsAt > now(), response.credential.notAfter > now() else {
                throw PasspointProvisioner.Error.reconciliationRequired
            }
        } else if let start = rotation.submittedAt, !(0..<Self.receiptWindow).contains(now().timeIntervalSince(start)) {
            throw PasspointProvisioner.Error.reconciliationRequired
        }
    }

    func submitRenewal(_ scope: String, _ enrollmentID: String, _ id: UUID) throws {
        var record = try current(scope, enrollmentID)
        guard let rotation = record.rotation, rotation.id == id, rotation.replacement == nil else {
            throw PasspointProvisioner.Error.reconciliationRequired
        }
        try checkRotation(rotation, scope)
        if rotation.submittedAt == nil {
            record.rotation?.submittedAt = now()
            try save(record, scope)
        }
    }

    func finishRenewal(_ scope: String, _ enrollmentID: String, _ id: UUID,
                       _ result: Passpoint.RenewalIssuance?) throws {
        var record = try current(scope, enrollmentID)
        guard let operation = record.rotation, operation.id == id else {
            throw PasspointProvisioner.Error.reconciliationRequired
        }
        if let result {
            guard result.enrollmentId == enrollmentID,
                  result.profile.homeSp == record.receipt?.profile.homeSp,
                  result.profile.naiRealm == record.receipt?.profile.naiRealm,
                  result.credential.credentialId != record.receipt?.credential.credentialId,
                  result.renewal.replacementCredentialId == result.credential.credentialId,
                  result.renewal.state == .pendingEAP, result.overlapEndsAt == result.renewal.overlapEndsAt else {
                throw PasspointProvisioner.Error.invalidRecord
            }
            record.rotation?.replacement = result
            try save(record, scope)
            if let value = record.rotation { try checkRotation(value, scope) }
        } else if operation.replacement == nil {
            record.rotation = nil
            try save(record, scope)
            try store.removeEAPKey(tag: eapTag(scope, id))
        }
    }

    func reconcile(_ scope: String, _ status: Passpoint.Enrollment) throws {
        guard let data = try store.record(tag: scope + ".issue") else { return }
        var record = try JSONDecoder().decode(IssueRecord.self, from: data)
        if record.selected == status.enrollmentId {
            try reconcileReplace(scope, record, status)
            return
        }
        guard record.outgoing == nil, record.receipt?.enrollmentId == status.enrollmentId,
              let rotation = record.rotation, let staged = rotation.replacement,
              let latest = status.latestRenewal,
              latest.operationId == staged.renewal.operationId,
              latest.replacementCredentialId == staged.credential.credentialId else { return }
        let retired: UUID
        switch latest.state {
        case .pendingEAP: return
        case .promoted:
            guard status.activeCredentialId == staged.credential.credentialId,
                  status.pendingCredentialId == nil,
                  try store.key(tag: eapTag(scope, rotation.id)) != nil else {
                throw PasspointProvisioner.Error.reconciliationRequired
            }
            retired = record.id
            record = IssueRecord(id: rotation.id, csr: rotation.csr, receipt: staged.issuance,
                                 purpose: record.purpose, transfer: record.transfer, installation: record.installation)
        case .expired, .cancelled:
            guard status.activeCredentialId == record.receipt?.credential.credentialId,
                  status.pendingCredentialId == nil else { throw PasspointProvisioner.Error.reconciliationRequired }
            retired = rotation.id
            record.rotation = nil
        }
        try save(record, scope)
        try store.removeEAPKey(tag: eapTag(scope, retired))
    }

    func installationReceipt(_ scope: String, _ active: Passpoint.Issuance) throws -> Passpoint.Issuance {
        let record = try current(scope, active.enrollmentId)
        guard let rotation = record.rotation else { return active }
        if rotation.submittedAt == nil && rotation.replacement == nil { return active }
        guard let staged = rotation.replacement else { throw PasspointProvisioner.Error.reconciliationRequired }
        try checkRotation(rotation, scope)
        return staged.issuance
    }
}

extension Passpoint.RenewalIssuance {
    var issuance: Passpoint.Issuance {
        .init(enrollmentId: enrollmentId, profile: profile, credential: credential, overlapEndsAt: overlapEndsAt)
    }
}
