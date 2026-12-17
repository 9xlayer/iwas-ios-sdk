import CryptoKit
import Foundation
import Security

/// Manages the installation identity and initial EAP credential for one signed-in account.
public struct PasspointProvisioner: Sendable {
    public struct GrantRequest: Sendable {
        public enum Purpose: String, Encodable, Sendable {
            case issue
            case recoveryList = "recovery_list"
            case recoveryReplace = "recovery_replace"
            case recoveryAdd = "recovery_add"
            case accountSwitch = "account_switch"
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

    /// Returns a local status lookup ID without issuing a grant or replaying a request.
    public func savedEnrollmentID() async throws -> String? {
        try await vault.savedEnrollmentID(scope)
    }

    /// Issues the initial credential, or returns the saved issuance receipt for this account.
    /// After an uncertain outcome, call again with the same account scope.
    public func issue() async throws -> Passpoint.Issuance {
        try await provision(.issue)
    }

    public func recoveryCandidates(cursor: String? = nil) async throws -> Passpoint.RecoveryCandidates {
        let identity = try await vault.discoveryIdentity(scope)
        let (client, token) = try await authorized(identity, purpose: .recoveryList, enrollmentID: nil)
        return try await client.recoveryCandidates(grant: token, cursor: cursor)
    }

    /// A new installation has no usable predecessor key. Preserve the selected enrollment.
    public func replaceInstallation(enrollmentID: String) async throws -> Passpoint.RenewalIssuance {
        guard !enrollmentID.isEmpty else { throw Error.invalidRecord }
        let pending = try await vault.prepareIssue(scope: scope, legacyScope: legacyScope,
                                                   purpose: .recoveryReplace, selected: enrollmentID)
        if let result = pending.replacement { return result }
        let (client, token) = try await authorized(
            pending.identity, purpose: .recoveryReplace, enrollmentID: enrollmentID
        ) { request in
            try await vault.markIssueSubmitted(scope: scope, id: pending.intent.idempotencyKey)
            return try await transport(request)
        }
        let result = try await client.replaceInstallation(enrollmentID: enrollmentID, grant: token, intent: pending.intent)
        try await vault.finishReplace(scope, pending.intent.idempotencyKey, result)
        return result
    }

    /// Use a fresh installation scope after step-up in the tenant app.
    public func addInstallation() async throws -> Passpoint.Issuance {
        try await provision(.recoveryAdd)
    }

    /// Read only the transfer already submitted for this exact account pair.
    public func pendingSwitchEnrollmentID(from source: Self) async throws -> String? {
        guard scope != source.scope, appId == source.appId, environment == source.environment else { return nil }
        return try await vault.pendingSwitchID(source: source.scope, target: scope)
    }

    /// Invoke on the incoming authenticated account after explicit user confirmation.
    public func switchAccount(from source: Self, enrollmentID: String, confirmed: Bool) async throws -> Passpoint.Issuance {
        guard confirmed, !enrollmentID.isEmpty, scope != source.scope, appId == source.appId,
              environment == source.environment else { throw Error.invalidAccountScope }
        return try await provision(.accountSwitch, transfer: .init(source: source.scope, enrollmentID: enrollmentID))
    }

    private func provision(_ purpose: GrantRequest.Purpose, transfer: PasspointVault.Transfer? = nil) async throws -> Passpoint.Issuance {
        let pending = try await vault.prepareIssue(scope: scope, legacyScope: legacyScope, purpose: purpose, transfer: transfer)
        if let receipt = pending.receipt { return receipt }
        let (client, grant) = try await authorized(
            pending.identity, purpose: purpose, enrollmentID: transfer?.enrollmentID
        ) { request in
            try Task.checkCancellation()
            try await vault.markIssueSubmitted(scope: scope, id: pending.intent.idempotencyKey)
            return try await transport(request)
        }
        let receipt: Passpoint.Issuance
        if let transfer {
            receipt = try await client.switchAccount(enrollmentID: transfer.enrollmentID, grant: grant, intent: pending.intent)
        } else if purpose == .recoveryAdd {
            receipt = try await client.addInstallation(grant: grant, intent: pending.intent)
        } else {
            receipt = try await client.issue(grant: grant, intent: pending.intent)
        }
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
            let issued: Passpoint.Issuance
            if let recovered = try await vault.pendingReplace(scope) {
                issued = recovered
            } else {
                let active = try await issue()
                issued = try await vault.installationReceipt(scope, active)
            }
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
        let identity = try await vault.existingIdentity(scope: scope, statusID: afterRevocation ? enrollmentID : nil)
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

private extension PasspointClient.Environment {
    var storageNamespace: String {
        switch self {
        case .sandbox: "sandbox"
        case .production: "production"
        }
    }
}
