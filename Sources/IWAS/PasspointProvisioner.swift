import CryptoKit
import Foundation
import Security

/// Manages the installation identity and initial EAP credential for one signed-in account.
public struct PasspointProvisioner: Sendable {
    public struct GrantRequest: Sendable {
        public enum Purpose: String, Encodable, Sendable {
            case issue
            case manage
            case status
        }

        public let environment: PasspointClient.Environment
        public let purpose: Purpose
        public let enrollmentID: String?
        public let installationPublicKey: PasspointInstallationPublicKey
    }

    public enum Error: Swift.Error, Equatable, Sendable {
        case invalidAccountScope
        case invalidKey
        case invalidRecord
        case signingFailed
        case keychainFailure(Int)
        case reconciliationRequired
    }

    public typealias GrantProvider = @Sendable (GrantRequest) async throws -> String
    public typealias OrganizationAccessProvider = @Sendable (String) async throws -> Void

    private let environment: PasspointClient.Environment
    private let scope: String
    private let grantProvider: GrantProvider
    private let vault: PasspointVault
    private let transport: PasspointClient.Transport
    private let organizationAccessProvider: OrganizationAccessProvider?
    @MainActor private static var setupInProgress = false

    /// Loads PasspointConfig.json from the host app bundle and creates an account-scoped client.
    /// Supply the signed-in customer’s stable opaque account scope at runtime.
    /// The grant provider is called only by an operation such as issue() or enrollment().
    public static func configure(
        bundle: Bundle = .main, resourceName: String = "PasspointConfig",
        accountScope: String, organizationAccessProvider: OrganizationAccessProvider? = nil,
        grantProvider: @escaping GrantProvider
    ) throws -> Self {
        let configuration = try PasspointConfiguration.load(bundle: bundle, resourceName: resourceName)
        return try Self(
            environment: configuration.environment,
            accountScope: accountScope,
            organizationAccessProvider: organizationAccessProvider,
            grantProvider: grantProvider
        )
    }

    /// Use a stable opaque account scope, unique to the signed-in tenant and customer.
    public init(
        environment: PasspointClient.Environment, accountScope: String,
        organizationAccessProvider: OrganizationAccessProvider? = nil,
        grantProvider: @escaping GrantProvider
    ) throws {
        try self.init(environment: environment, accountScope: accountScope,
                      organizationAccessProvider: organizationAccessProvider,
                      grantProvider: grantProvider, vault: .shared,
                      transport: PasspointClient.makeHTTPTransport())
    }

    init(
        environment: PasspointClient.Environment, accountScope: String,
        organizationAccessProvider: OrganizationAccessProvider? = nil,
        grantProvider: @escaping GrantProvider, vault: PasspointVault,
        transport: @escaping PasspointClient.Transport
    ) throws {
        guard !accountScope.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw Error.invalidAccountScope }
        self.environment = environment
        self.scope = environment.storageNamespace + "." + SHA256.hash(data: Data(accountScope.utf8))
            .map { String(format: "%02x", $0) }.joined()
        self.grantProvider = grantProvider
        self.organizationAccessProvider = organizationAccessProvider
        self.vault = vault
        self.transport = transport
    }

    /// Issues the initial credential, or returns the saved issuance receipt for this account.
    /// After an uncertain outcome, call again with the same account scope.
    public func issue() async throws -> Passpoint.Issuance {
        let pending = try await vault.prepareIssue(scope: scope)
        if let receipt = pending.receipt { return receipt }
        let (client, grant) = try await authorized(pending.identity, purpose: .issue, enrollmentID: nil)
        let receipt = try await client.issue(grant: grant, intent: pending.intent)
        try await vault.completeIssue(scope: scope, id: pending.intent.idempotencyKey, receipt: receipt)
        return receipt
    }

    /// Uses the organization access provider set when the signed-in session was configured.
    @MainActor
    public func setupWiFi() async throws -> PasspointSetupResult {
        guard let organizationAccessProvider else {
            throw PasspointSetupFailure(
                stage: .preflight, underlyingError: PasspointSetupError.missingOrganizationAccessProvider
            )
        }
        return try await setupWiFi { enrollmentID in
            try await organizationAccessProvider(enrollmentID)
        }
    }

    /// Call from a user action while the app is in the foreground.
    /// The authorization closure receives the issued enrollment ID and confirms organization-wide access.
    @MainActor
    public func setupWiFi(
        authorizeOrganizationAccess: (String) async throws -> Void
    ) async throws -> PasspointSetupResult {
        guard !Self.setupInProgress else {
            throw PasspointSetupFailure(stage: .preflight, underlyingError: PasspointSetupError.setupInProgress)
        }
        Self.setupInProgress = true
        defer { Self.setupInProgress = false }
        return try await setupWiFi(
            authorizeOrganizationAccess: authorizeOrganizationAccess,
            preflight: PasspointNativeInstaller.preflight
        ) { issued in
            let publicKey = try await vault.eapPublicKey(scope: scope, issuance: issued)
            return try await PasspointNativeInstaller.apply(issued, eapPublicKey: publicKey)
        }
    }

    @MainActor
    func setupWiFi(
        authorizeOrganizationAccess: (String) async throws -> Void,
        preflight: () throws -> Void,
        install: (Passpoint.Issuance) async throws -> PasspointSetupResult.Configuration
    ) async throws -> PasspointSetupResult {
        var stage = PasspointSetupFailure.Stage.preflight
        var enrollmentID: String?
        do {
            try preflight()
            try Task.checkCancellation()
            stage = .issuance
            let issued = try await issue()
            enrollmentID = issued.enrollmentId
            guard issued.credential.notAfter > Date() else { throw PasspointSetupError.credentialExpired }
            try Task.checkCancellation()
            stage = .organizationAccess
            try await authorizeOrganizationAccess(issued.enrollmentId)
            try Task.checkCancellation()
            stage = .installation
            let configuration = try await install(issued)
            return PasspointSetupResult(issuance: issued, configuration: configuration)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw PasspointSetupFailure(stage: stage, underlyingError: error, enrollmentID: enrollmentID)
        }
    }

    public func enrollment(enrollmentID: String, afterRevocation: Bool = false) async throws -> Passpoint.Enrollment {
        let identity = try await vault.existingIdentity(scope: scope)
        let (client, grant) = try await authorized(
            identity, purpose: afterRevocation ? .status : .manage, enrollmentID: enrollmentID
        )
        return try await client.enrollment(enrollmentID: enrollmentID, grant: grant)
    }

    private func authorized(
        _ identity: PasspointVault.Identity, purpose: GrantRequest.Purpose, enrollmentID: String?
    ) async throws -> (PasspointClient, String) {
        let grant = try await grantProvider(GrantRequest(
            environment: environment, purpose: purpose, enrollmentID: enrollmentID,
            installationPublicKey: identity.publicKey
        ))
        return (PasspointClient(environment: environment, signer: identity.signer, transport: transport), grant)
    }
}

actor PasspointVault {
    static let shared = PasspointVault(store: PasspointKeychain())
    private static let receiptWindow: TimeInterval = 24 * 60 * 60

    struct Identity: Sendable {
        let publicKey: PasspointInstallationPublicKey
        let signer: PasspointProofSigner
    }

    struct PreparedIssue: Sendable {
        let intent: Passpoint.CredentialIntent
        let identity: Identity
        let receipt: Passpoint.Issuance?
    }

    private struct IssueRecord: Codable {
        let id: UUID
        let createdAt: Date
        let csr: String
        var receipt: Passpoint.Issuance?
    }

    private let store: any PasspointKeyStore
    private let now: @Sendable () -> Date

    init(store: any PasspointKeyStore, now: @escaping @Sendable () -> Date = { Date() }) {
        self.store = store
        self.now = now
    }

    func prepareIssue(scope: String) throws -> PreparedIssue {
        let recordTag = scope + ".issue"
        if let data = try store.record(tag: recordTag) {
            let record = try JSONDecoder().decode(IssueRecord.self, from: data)
            guard record.receipt != nil || now().timeIntervalSince(record.createdAt) < Self.receiptWindow,
                  try store.key(tag: eapTag(scope, record.id)) != nil else {
                throw PasspointProvisioner.Error.reconciliationRequired
            }
            return PreparedIssue(intent: .init(idempotencyKey: record.id, csrPEM: record.csr),
                                 identity: try existingIdentity(scope: scope), receipt: record.receipt)
        }

        let identity = try identity(for: loadOrCreateKey(tag: installationTag(scope)), tag: installationTag(scope))
        let id = UUID()
        let eap = PasspointDeviceKey(reference: try store.createEAPKey(tag: eapTag(scope, id)))
        let csr = try PasspointCSR.make(publicKey: eap.publicKeyBytes(), sign: eap.sign)
        let record = IssueRecord(id: id, createdAt: now(), csr: csr, receipt: nil)
        try store.saveRecord(JSONEncoder().encode(record), tag: recordTag, replacing: false)
        return PreparedIssue(intent: .init(idempotencyKey: id, csrPEM: csr), identity: identity, receipt: nil)
    }

    func completeIssue(scope: String, id: UUID, receipt: Passpoint.Issuance) throws {
        let tag = scope + ".issue"
        guard let data = try store.record(tag: tag) else { throw PasspointProvisioner.Error.invalidRecord }
        var record = try JSONDecoder().decode(IssueRecord.self, from: data)
        guard record.id == id else { throw PasspointProvisioner.Error.invalidRecord }
        record.receipt = receipt
        try store.saveRecord(JSONEncoder().encode(record), tag: tag, replacing: true)
    }

    func eapPublicKey(scope: String, issuance: Passpoint.Issuance) throws -> Data {
        guard let data = try store.record(tag: scope + ".issue"),
              let record = try? JSONDecoder().decode(IssueRecord.self, from: data),
              record.receipt?.enrollmentId == issuance.enrollmentId,
              record.receipt?.credential.credentialId == issuance.credential.credentialId,
              let key = try store.key(tag: eapTag(scope, record.id)) else {
            throw PasspointSetupError.identityUnavailable
        }
        return try PasspointDeviceKey(reference: key).publicKeyBytes()
    }

    func existingIdentity(scope: String) throws -> Identity {
        guard let key = try store.key(tag: installationTag(scope)) else {
            throw PasspointProvisioner.Error.reconciliationRequired
        }
        return try identity(for: key, tag: installationTag(scope))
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

    private func eapTag(_ scope: String, _ id: UUID) -> String { scope + ".eap." + id.uuidString }
}

private extension PasspointClient.Environment {
    var storageNamespace: String {
        switch self {
        case .sandbox: "sandbox"
        case .production: "production"
        }
    }
}
