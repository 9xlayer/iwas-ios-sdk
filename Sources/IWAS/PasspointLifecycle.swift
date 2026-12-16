import Foundation

public enum PasspointInstallState: Sendable {
    case unknown, installing, applied, alreadyAssociated, failed
}

public struct PasspointSnapshot: Sendable {
    public var installation: PasspointInstallState = .unknown
    public internal(set) var enrollment: Passpoint.Enrollment?
    public internal(set) var stale = true

    public enum Network: String, Sendable {
        case unknown, active, pendingEAP, promoted, expired, cancelled, revoked
        case enforcementPending, enforced, deadlineUnverified
    }

    public var network: Network {
        guard let enrollment else { return .unknown }
        if enrollment.state == .revoked {
            switch enrollment.latestRevocation?.state {
            case .enforcementPending: return .enforcementPending
            case .enforced: return .enforced
            case .deadlineUnverified: return .deadlineUnverified
            case nil: return .revoked
            }
        }
        switch enrollment.latestRenewal?.state {
        case .pendingEAP: return .pendingEAP
        case .promoted: return .promoted
        case .expired: return .expired
        case .cancelled: return .cancelled
        case nil: return .active
        }
    }
    public var pending: Bool { network == .pendingEAP || network == .enforcementPending }
}

/// One monitor per signed-in account and enrollment. Cancel observation on backgrounding.
@MainActor public final class PasspointLifecycle {
    public private(set) var snapshot = PasspointSnapshot()
    private let id: String
    private let fetch: @Sendable () async throws -> Passpoint.Enrollment
    private var generation = 0
    private static let backoffSeconds: [UInt64] = [1, 2, 4, 8, 16]

    public convenience init(provisioner: PasspointProvisioner, enrollmentID: String) {
        self.init(id: enrollmentID) {
            try await provisioner.enrollment(enrollmentID: enrollmentID, afterRevocation: true)
        }
    }

    init(id: String, fetch: @escaping @Sendable () async throws -> Passpoint.Enrollment) {
        self.id = id
        self.fetch = fetch
    }

    public func installation(_ state: PasspointInstallState) { snapshot.installation = state }

    @discardableResult public func refresh() async throws -> PasspointSnapshot {
        generation += 1
        let ticket = generation
        do {
            let status = try await fetch()
            try Task.checkCancellation()
            guard ticket == generation else { return snapshot }
            guard status.enrollmentId == id else { throw PasspointProvisioner.Error.invalidRecord }
            let old = snapshot.enrollment
            if status.state == .revoked {
                if let time = old?.latestRevocation?.updatedAt,
                   (status.latestRevocation?.updatedAt ?? .distantPast) < time { return snapshot }
            } else {
                if old?.state == .revoked { return snapshot }
                if let time = old?.latestRenewal?.updatedAt,
                   (status.latestRenewal?.updatedAt ?? .distantPast) < time { return snapshot }
            }
            snapshot.enrollment = status
            snapshot.stale = false
            return snapshot
        } catch {
            if ticket == generation && !Task.isCancelled { snapshot.stale = true }
            throw error
        }
    }

    public func observe(_ onChange: (PasspointSnapshot) -> Void) async throws {
        onChange(try await refresh())
        for seconds in Self.backoffSeconds {
            guard snapshot.pending else { return }
            try await Task.sleep(nanoseconds: seconds * 1_000_000_000)
            onChange(try await refresh())
        }
    }
}
