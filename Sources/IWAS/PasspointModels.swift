import Foundation

public enum Passpoint {
    /// Reuse the same intent after an uncertain outcome, including after a grant refresh.
    public struct CredentialIntent: Sendable {
        public let idempotencyKey: UUID
        public let csrPEM: String

        public init(idempotencyKey: UUID, csrPEM: String) {
            self.idempotencyKey = idempotencyKey
            self.csrPEM = csrPEM
        }
    }

    public enum Platform: String, Decodable, Sendable {
        case iOS = "IOS"
        case android = "ANDROID"
        case windows = "WINDOWS"
        case macOS = "MACOS"
    }

    public struct Profile: Codable, Sendable {
        public let homeSp: String
        public let naiRealm: String
        public let trustedServerNames: [String]
        public let trustAnchorsPem: [String]
    }

    public struct Credential: Codable, Sendable {
        public let credentialId: String
        public let certificateChainPem: [String]
        public let notAfter: Date
    }

    public struct Issuance: Codable, Sendable {
        public let enrollmentId: String
        public let profile: Profile
        public let credential: Credential
        public let overlapEndsAt: Date?
    }

    public struct RenewalIssuance: Decodable, Sendable {
        public let enrollmentId: String
        public let profile: Profile
        public let credential: Credential
        public let renewal: RenewalStatus
        public let overlapEndsAt: Date?
    }

    public struct RecoveryCandidates: Decodable, Sendable {
        public struct Candidate: Decodable, Sendable {
            public let enrollmentId: String
            public let platform: Platform
            public let createdAt: Date
            public let label: String?
        }

        public let items: [Candidate]
        public let nextCursor: String?
    }

    public struct Enrollment: Decodable, Sendable {
        public enum State: String, Decodable, Sendable {
            case active = "ACTIVE"
            case revoked = "REVOKED"
        }

        public let enrollmentId: String
        public let state: State
        public let activeCredentialId: String?
        public let pendingCredentialId: String?
        public let latestRenewal: RenewalStatus?
        public let latestRevocation: RevocationStatus?

        private enum CodingKeys: String, CodingKey {
            case enrollmentId, state, activeCredentialId, pendingCredentialId, latestRenewal, latestRevocation
        }

        public init(from decoder: Decoder) throws {
            let values = try decoder.container(keyedBy: CodingKeys.self)
            enrollmentId = try values.decode(String.self, forKey: .enrollmentId)
            state = try values.decode(State.self, forKey: .state)
            activeCredentialId = try values.decode(String?.self, forKey: .activeCredentialId)
            pendingCredentialId = try values.decodeIfPresent(String.self, forKey: .pendingCredentialId)
            latestRenewal = try values.decodeIfPresent(RenewalStatus.self, forKey: .latestRenewal)
            latestRevocation = try values.decodeIfPresent(RevocationStatus.self, forKey: .latestRevocation)
        }
    }

    public struct RenewalStatus: Decodable, Sendable {
        public enum State: String, Decodable, Sendable {
            case pendingEAP = "PENDING_EAP"
            case promoted = "PROMOTED"
            case expired = "EXPIRED"
            case cancelled = "CANCELLED"
        }

        public enum Reason: String, Decodable, Sendable {
            case overlapExpired = "OVERLAP_EXPIRED"
            case enrollmentRevoked = "ENROLLMENT_REVOKED"
            case superseded = "SUPERSEDED"
        }

        public let operationId: String
        public let state: State
        public let replacementCredentialId: String
        public let overlapEndsAt: Date
        public let updatedAt: Date
        public let reason: Reason?
    }

    public struct RevocationStatus: Decodable, Sendable {
        public enum State: String, Decodable, Sendable {
            case enforcementPending = "ENFORCEMENT_PENDING"
            case enforced = "ENFORCED"
            case deadlineUnverified = "DEADLINE_UNVERIFIED"
        }

        public enum Evidence: String, Decodable, Sendable {
            case noActiveSessions = "NO_ACTIVE_SESSIONS"
            case nasSessionEndConfirmed = "NAS_SESSION_END_CONFIRMED"
            case validatedTimeoutElapsed = "VALIDATED_TIMEOUT_ELAPSED"
        }

        public let operationId: String
        public let state: State
        public let revokedAt: Date
        public let enforcementDeadline: Date
        public let updatedAt: Date
        public let evidence: Evidence?
    }

    /// Carries allowlisted diagnostic data. The HTTP status is the status received on the wire.
    public struct HTTPFailure: Error, Sendable {
        public let status: Int
        public let code: String?
        public let traceId: String?
        /// The Retry-After header can contain delta seconds or an HTTP date.
        public let retryAfter: String?
    }

    public enum ClientError: Error, Equatable, Sendable {
        case invalidAPIOrigin
        case invalidEnrollmentID
        case invalidGrant
        case nonHTTPResponse
        case invalidResponse(status: Int)
    }
}
