import Foundation

extension PasspointVault {
    struct Transfer: Codable, Equatable, Sendable {
        let source: String
        let enrollmentID: String
    }

    func pendingSwitchID(source: String, target: String) throws -> String? {
        guard let pending = try readIssue(target), pending.receipt == nil,
              pending.purpose == PasspointProvisioner.GrantRequest.Purpose.accountSwitch.rawValue,
              let transfer = pending.transfer, transfer.source == source,
              try readIssue(source)?.outgoing == target else { return nil }
        _ = try requireSource(transfer, target: target)
        return transfer.enrollmentID
    }

    func savedEnrollmentID(_ scope: String) throws -> String? {
        guard let record = try readIssue(scope) else { return nil }
        guard record.outgoing == nil else { throw PasspointProvisioner.Error.reconciliationRequired }
        return record.replacement?.enrollmentId ?? record.receipt?.enrollmentId
    }

    func readIssue(_ scope: String) throws -> IssueRecord? {
        guard let data = try store.record(tag: scope + ".issue") else { return nil }
        return try JSONDecoder().decode(IssueRecord.self, from: data)
    }

    func requireSource(_ transfer: Transfer, target: String) throws -> IssueRecord {
        guard let record = try readIssue(transfer.source),
              record.receipt?.enrollmentId == transfer.enrollmentID,
              record.outgoing == nil || record.outgoing == target,
              try store.key(tag: eapTag(transfer.source, record.id)) != nil else {
            throw PasspointProvisioner.Error.reconciliationRequired
        }
        return record
    }

    func fenceSource(_ transfer: Transfer, target: String) throws {
        var record = try requireSource(transfer, target: target)
        if record.outgoing == nil {
            record.outgoing = target
            try store.saveRecord(JSONEncoder().encode(record), tag: transfer.source + ".issue", replacing: true)
        }
    }

    func finishTransfer(_ transfer: Transfer, target: String) throws {
        guard let previous = try readIssue(transfer.source),
              previous.receipt?.enrollmentId == transfer.enrollmentID, previous.outgoing == target else { return }
        try discardRevokedIssue(scope: transfer.source, enrollmentID: transfer.enrollmentID, completingSwitch: true)
    }

    func rememberStatusKey(_ record: IssueRecord, scope: String, enrollmentID: String) throws {
        guard let alias = record.installation else { return }
        let tag = statusTag(scope, enrollmentID)
        try store.saveRecord(Data(alias.utf8), tag: tag, replacing: store.record(tag: tag) != nil)
    }

    func statusTag(_ scope: String, _ id: String) -> String { scope + ".status." + id }
}

extension PasspointVault {
    func checkReplace(_ result: Passpoint.RenewalIssuance) throws {
        guard result.renewal.overlapEndsAt > now(), result.credential.notAfter > now() else {
            throw PasspointProvisioner.Error.reconciliationRequired
        }
    }

    func finishReplace(_ scope: String, _ id: UUID, _ result: Passpoint.RenewalIssuance) throws {
        guard var record = try readIssue(scope), record.id == id, record.selected == result.enrollmentId,
              result.renewal.state == .pendingEAP,
              result.overlapEndsAt == result.renewal.overlapEndsAt,
              result.credential.credentialId == result.renewal.replacementCredentialId else {
            throw PasspointProvisioner.Error.invalidRecord
        }
        record.replacement = result
        try store.saveRecord(JSONEncoder().encode(record), tag: scope + ".issue", replacing: true)
        try checkReplace(result)
    }

    func pendingReplace(_ scope: String) throws -> Passpoint.Issuance? {
        guard let result = try readIssue(scope)?.replacement else { return nil }
        try checkReplace(result)
        return result.issuance
    }

    func reconcileReplace(_ scope: String, _ saved: IssueRecord, _ status: Passpoint.Enrollment) throws {
        guard let result = saved.replacement, let latest = status.latestRenewal,
              latest.operationId == result.renewal.operationId,
              latest.replacementCredentialId == result.credential.credentialId else { return }
        switch latest.state {
        case .pendingEAP: return
        case .promoted:
            guard status.activeCredentialId == result.credential.credentialId, status.pendingCredentialId == nil,
                  try store.key(tag: eapTag(scope, saved.id)) != nil else {
                throw PasspointProvisioner.Error.reconciliationRequired
            }
            var current = saved
            current.selected = nil
            current.replacement = nil
            current.receipt = result.issuance
            current.purpose = "issue"
            try store.saveRecord(JSONEncoder().encode(current), tag: scope + ".issue", replacing: true)
        case .expired, .cancelled:
            guard status.pendingCredentialId == nil, status.activeCredentialId != result.credential.credentialId else {
                throw PasspointProvisioner.Error.reconciliationRequired
            }
            try store.removeRevokedIssue(recordTag: scope + ".issue", eapKeyTag: eapTag(scope, saved.id))
        }
    }
}
