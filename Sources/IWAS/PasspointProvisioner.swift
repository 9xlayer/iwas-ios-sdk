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
        public let appId: String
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

    private let environment: PasspointClient.Environment
    private let appId: String
    private let scope: String
    private let legacyScope: String
    private let grantProvider: GrantProvider
    private let vault: PasspointVault
    private let transport: PasspointClient.Transport
    @MainActor private static var setupInProgress = false

    /// Loads PasspointConfig.json from the host app bundle and creates an account-scoped client.
    /// Supply the signed-in customer’s stable opaque account scope at runtime.
    /// The grant provider is called only by an operation such as issue() or enrollment().
    public static func configure(
        bundle: Bundle = .main, resourceName: String = "PasspointConfig",
        accountScope: String,
        grantProvider: @escaping GrantProvider
    ) throws -> Self {
        let configuration = try PasspointConfiguration.load(bundle: bundle, resourceName: resourceName)
        return try Self(
            environment: configuration.environment,
            appId: configuration.appId,
            accountScope: accountScope,
            grantProvider: grantProvider
        )
    }

    /// Use a stable opaque account scope, unique to the signed-in tenant and customer.
    public init(
        environment: PasspointClient.Environment, appId: String, accountScope: String,
        grantProvider: @escaping GrantProvider
    ) throws {
        try self.init(environment: environment, appId: appId, accountScope: accountScope,
                      grantProvider: grantProvider, vault: .shared,
                      transport: PasspointClient.makeHTTPTransport())
    }

    init(
        environment: PasspointClient.Environment, appId: String, accountScope: String,
        grantProvider: @escaping GrantProvider, vault: PasspointVault,
        transport: @escaping PasspointClient.Transport
    ) throws {
        guard !accountScope.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw Error.invalidAccountScope }
        guard PasspointConfiguration.isValidAppID(appId) else { throw PasspointConfiguration.Error.invalidField("appId") }
        self.environment = environment
        self.appId = appId
        let accountDigest = SHA256.hash(data: Data(accountScope.utf8))
            .map { String(format: "%02x", $0) }.joined()
        self.scope = "\(environment.storageNamespace).\(appId).\(accountDigest)"
        self.legacyScope = "\(environment.storageNamespace).\(accountDigest)"
        self.grantProvider = grantProvider
        self.vault = vault
        self.transport = transport
    }

    /// Issues the initial credential, or returns the saved issuance receipt for this account.
    /// After an uncertain outcome, call again with the same account scope.
    public func issue() async throws -> Passpoint.Issuance {
        let pending = try await vault.prepareIssue(scope: scope, legacyScope: legacyScope)
        if let receipt = pending.receipt { return receipt }
        let (client, grant) = try await authorized(
            pending.identity, purpose: .issue, enrollmentID: nil
        ) { request in
            try Task.checkCancellation()
            try await vault.markIssueSubmitted(scope: scope, id: pending.intent.idempotencyKey)
            return try await transport(request)
        }
        let receipt = try await client.issue(grant: grant, intent: pending.intent)
        try await vault.completeIssue(scope: scope, id: pending.intent.idempotencyKey, receipt: receipt)
        return receipt
    }

    /// Stage a new credential. Only a matching promoted enrollment read retires the active key.
    public func renewCredential(enrollmentID: String) async throws -> Passpoint.RenewalIssuance {
        let identity = try await vault.existingIdentity(scope: scope)
        let operation = try await vault.prepareRenewal(scope, enrollmentID)
        if let staged = operation.replacement { return staged }
        let (client, grant) = try await authorized(identity, purpose: .manage, enrollmentID: enrollmentID)
        try Task.checkCancellation()
        try await vault.submitRenewal(scope, enrollmentID, operation.id)
        do {
            let response = try await client.renewCredential(
                enrollmentID: enrollmentID, grant: grant, intent: operation.intent
            )
            try await vault.finishRenewal(scope, enrollmentID, operation.id, response)
            return response
        } catch let failure as Passpoint.HTTPFailure where failure.status == 409 &&
            (failure.code == "RENEW_NOT_DUE" || failure.code == "RECOVERY_REQUIRED") {
            try await vault.finishRenewal(scope, enrollmentID, operation.id, nil)
            throw failure
        }
    }

    /// Call from a foreground user action.
    @MainActor
    public func setupWiFi() async throws -> PasspointSetupResult {
        guard !Self.setupInProgress else {
            throw PasspointSetupFailure(stage: .preflight, underlyingError: PasspointSetupError.setupInProgress)
        }
        Self.setupInProgress = true
        defer { Self.setupInProgress = false }
        return try await setupWiFi(
            preflight: PasspointNativeInstaller.preflight
        ) { issued in
            let publicKey = try await vault.eapPublicKey(scope: scope, issuance: issued)
            return try await PasspointNativeInstaller.apply(issued, eapPublicKey: publicKey)
        }
    }

    @MainActor
    func setupWiFi(
        preflight: () throws -> Void,
        install: (Passpoint.Issuance) async throws -> PasspointSetupResult.Configuration
    ) async throws -> PasspointSetupResult {
        var stage = PasspointSetupFailure.Stage.preflight
        var enrollmentID: String?
        do {
            try preflight()
            try Task.checkCancellation()
            stage = .issuance
            let active = try await issue()
            let issued = try await vault.installationReceipt(scope, active)
            enrollmentID = issued.enrollmentId
            guard issued.credential.notAfter > Date() else { throw PasspointSetupError.credentialExpired }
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
        let enrollment = try await client.enrollment(enrollmentID: enrollmentID, grant: grant)
        guard enrollment.enrollmentId == enrollmentID else {
            throw Passpoint.ClientError.invalidResponse(status: 200)
        }
        if enrollment.state == .revoked {
            try await vault.discardRevokedIssue(scope: scope, enrollmentID: enrollmentID)
        } else {
            try await vault.reconcile(scope, enrollment)
        }
        return enrollment
    }

    private func authorized(
        _ identity: PasspointVault.Identity, purpose: GrantRequest.Purpose, enrollmentID: String?,
        transport operationTransport: PasspointClient.Transport? = nil
    ) async throws -> (PasspointClient, String) {
        let grant = try await grantProvider(GrantRequest(
            environment: environment, appId: appId, purpose: purpose, enrollmentID: enrollmentID,
            installationPublicKey: identity.publicKey
        ))
        let client = PasspointClient(environment: environment, appId: appId, signer: identity.signer,
                                     transport: operationTransport ?? transport)
        return (client, grant)
    }
}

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
    }

    struct IssueRecord: Codable {
        let id: UUID
        let csr: String
        var submittedAt: Date?
        var receipt: Passpoint.Issuance?
        var rotation: Rotation?
    }

    let store: any PasspointKeyStore
    let now: @Sendable () -> Date

    init(store: any PasspointKeyStore, now: @escaping @Sendable () -> Date = { Date() }) {
        self.store = store
        self.now = now
    }

    func prepareIssue(scope: String, legacyScope: String? = nil) throws -> PreparedIssue {
        let recordTag = scope + ".issue"
        if let data = try store.record(tag: recordTag) {
            let record = try JSONDecoder().decode(IssueRecord.self, from: data)
            try requireRetryWindow(record)
            guard try store.key(tag: eapTag(scope, record.id)) != nil else {
                throw PasspointProvisioner.Error.reconciliationRequired
            }
            return PreparedIssue(intent: .init(idempotencyKey: record.id, csrPEM: record.csr),
                                 identity: try existingIdentity(scope: scope), receipt: record.receipt)
        }
        if let legacyScope, try store.record(tag: legacyScope + ".issue") != nil {
            throw PasspointProvisioner.Error.reconciliationRequired
        }

        let identity = try identity(for: loadOrCreateKey(tag: installationTag(scope)), tag: installationTag(scope))
        let id = UUID()
        let eap = PasspointDeviceKey(reference: try store.createEAPKey(tag: eapTag(scope, id)))
        let csr = try PasspointCSR.make(publicKey: eap.publicKeyBytes(), sign: eap.sign)
        let record = IssueRecord(id: id, csr: csr, submittedAt: nil, receipt: nil)
        try store.saveRecord(JSONEncoder().encode(record), tag: recordTag, replacing: false)
        return PreparedIssue(intent: .init(idempotencyKey: id, csrPEM: csr), identity: identity, receipt: nil)
    }

    func markIssueSubmitted(scope: String, id: UUID) throws {
        let tag = scope + ".issue"
        guard let data = try store.record(tag: tag) else { throw PasspointProvisioner.Error.invalidRecord }
        var record = try JSONDecoder().decode(IssueRecord.self, from: data)
        guard record.id == id else { throw PasspointProvisioner.Error.invalidRecord }
        try requireRetryWindow(record)
        if record.submittedAt == nil && record.receipt == nil {
            record.submittedAt = now()
            try store.saveRecord(JSONEncoder().encode(record), tag: tag, replacing: true)
        }
    }

    private func requireRetryWindow(_ record: IssueRecord) throws {
        if record.receipt == nil, let submittedAt = record.submittedAt,
           now().timeIntervalSince(submittedAt) >= Self.receiptWindow {
            throw PasspointProvisioner.Error.reconciliationRequired
        }
    }

    func completeIssue(scope: String, id: UUID, receipt: Passpoint.Issuance) throws {
        let tag = scope + ".issue"
        guard let data = try store.record(tag: tag) else { throw PasspointProvisioner.Error.invalidRecord }
        var record = try JSONDecoder().decode(IssueRecord.self, from: data)
        guard record.id == id else { throw PasspointProvisioner.Error.invalidRecord }
        record.receipt = receipt
        try store.saveRecord(JSONEncoder().encode(record), tag: tag, replacing: true)
    }

    func discardRevokedIssue(scope: String, enrollmentID: String) throws {
        // Re-read inside the actor. The status request may predate a new issuance.
        let tag = scope + ".issue"
        guard let data = try store.record(tag: tag) else { return }
        let record = try JSONDecoder().decode(IssueRecord.self, from: data)
        guard record.receipt?.enrollmentId == enrollmentID else { return }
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
              record.receipt?.enrollmentId == issuance.enrollmentId else {
            throw PasspointSetupError.identityUnavailable
        }
        let keyID: UUID
        if let pending = record.rotation, pending.replacement?.credential.credentialId == issuance.credential.credentialId {
            keyID = pending.id
        } else if record.receipt?.credential.credentialId == issuance.credential.credentialId {
            keyID = record.id
        } else { throw PasspointSetupError.identityUnavailable }
        guard let key = try store.key(tag: eapTag(scope, keyID)) else {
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

    func eapTag(_ scope: String, _ id: UUID) -> String { scope + ".eap." + id.uuidString }
}

private extension PasspointClient.Environment {
    var storageNamespace: String {
        switch self {
        case .sandbox: "sandbox"
        case .production: "production"
        }
    }
}
