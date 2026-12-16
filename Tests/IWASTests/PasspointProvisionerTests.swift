import CryptoKit
import Foundation
import Security
import Testing
@testable import IWAS

@Test func managedIssueReusesKeysAndIntentAfterRestart() async throws {
    let store = MemoryKeyStore()
    let backend = IssueBackend()
    let first = try provisioner(vault: PasspointVault(store: store), backend: backend)
    await #expect(throws: URLError.self) { try await first.issue() }

    let reopened = try provisioner(vault: PasspointVault(store: store), backend: backend)
    #expect(try await reopened.issue().enrollmentId == "enrollment-A")
    #expect(try await reopened.issue().enrollmentId == "enrollment-A")
    let requests = await backend.requests
    let grants = await backend.grants
    try #require(requests.count == 2 && grants.count == 2)
    #expect(grants[0].purpose == .issue && grants[0].enrollmentID == nil)
    #expect(grants[0].installationPublicKey == grants[1].installationPublicKey)
    #expect(requests[0].httpBody == requests[1].httpBody)
    #expect(requests[0].value(forHTTPHeaderField: "Idempotency-Key") ==
        requests[1].value(forHTTPHeaderField: "Idempotency-Key"))
    #expect(requests[0].value(forHTTPHeaderField: "DPoP") != requests[1].value(forHTTPHeaderField: "DPoP"))
    #expect(requests[1].value(forHTTPHeaderField: "Authorization") == "DPoP grant-2")
    let proof = try #require(requests[1].value(forHTTPHeaderField: "DPoP"))
    let segments = proof.split(separator: ".")
    try #require(segments.count == 3)
    let jwk = grants[1].installationPublicKey
    let publicBytes = try Data([4]) + base64URL(jwk.x) + base64URL(jwk.y)
    let installationKey = try P256.Signing.PublicKey(x963Representation: publicBytes)
    let signature = try P256.Signing.ECDSASignature(rawRepresentation: base64URL(String(segments[2])))
    #expect(installationKey.isValidSignature(signature, for: Data(segments.prefix(2).joined(separator: ".").utf8)))

    let body = try JSONDecoder().decode([String: String].self, from: #require(requests[0].httpBody))
    let csr = try #require(body["csrPem"])
    #if os(macOS)
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }
    let file = directory.appendingPathComponent("request.pem")
    try Data(csr.utf8).write(to: file)
    let openssl = Process()
    openssl.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
    openssl.arguments = ["req", "-in", file.path, "-verify", "-pubkey", "-noout"]
    let stdout = Pipe()
    let stderr = Pipe()
    openssl.standardOutput = stdout
    openssl.standardError = stderr
    try openssl.run()
    let publicPEM = String(decoding: stdout.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    let verification = String(decoding: stderr.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    openssl.waitUntilExit()
    #expect(openssl.terminationStatus == 0)
    #expect(verification.contains("verify OK"))
    let encoded = publicPEM.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
    let der = try #require(Data(base64Encoded: encoded))
    let eapKey = try P256.Signing.PublicKey(x963Representation: Data(der.suffix(65)))
    #expect(PasspointInstallationPublicKey(eapKey) != grants[0].installationPublicKey)
    #endif
}

@Test func expiredUncertainIssueRequiresReconciliationAndKeepsKeysScoped() async throws {
    let store = MemoryKeyStore()
    let start = Date(timeIntervalSince1970: 1_800_000_000)
    let before = PasspointVault(store: store, now: { start })
    let original = try await before.prepareIssue(scope: "sandbox.account-A")
    let other = try await before.prepareIssue(scope: "production.account-A")
    try await before.markIssueSubmitted(scope: "sandbox.account-A", id: original.intent.idempotencyKey)
    #expect(original.identity.publicKey != other.identity.publicKey)
    #expect(original.intent.csrPEM != other.intent.csrPEM)
    let after = PasspointVault(store: store, now: { start.addingTimeInterval(86_400) })
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) {
        try await after.prepareIssue(scope: "sandbox.account-A")
    }
}

@Test func grantFailureBeforeSubmissionCanRetryAfterTheReceiptWindow() async throws {
    let store = MemoryKeyStore()
    let backend = IssueBackend(loseFirstRequest: false)
    let start = Date(timeIntervalSince1970: 1_800_000_000)
    let original = try PasspointProvisioner(
        environment: .sandbox, appId: "app-A", accountScope: "tenant-A:account-A",
        grantProvider: { _ in throw URLError(.notConnectedToInternet) },
        vault: PasspointVault(store: store, now: { start })
    ) { request in
        try await backend.send(request)
    }
    await #expect(throws: URLError.self) { try await original.issue() }
    #expect(await backend.requests.isEmpty)

    let reopened = try provisioner(
        vault: PasspointVault(store: store, now: { start.addingTimeInterval(86_401) }),
        backend: backend
    )
    #expect(try await reopened.issue().enrollmentId == "enrollment-A")
    #expect(await backend.requests.count == 1)
    #expect(await backend.grants.count == 1)
}

@Test func legacyIssueWithoutAnAppIDRequiresReconciliation() async throws {
    let store = MemoryKeyStore()
    let vault = PasspointVault(store: store)
    let backend = IssueBackend(loseFirstRequest: false)
    let account = "tenant-A:account-A"
    let digest = SHA256.hash(data: Data(account.utf8)).map { String(format: "%02x", $0) }.joined()
    let legacyScope = "sandbox." + digest
    let legacy = try await vault.prepareIssue(scope: legacyScope)
    let client = try provisioner(vault: vault, backend: backend, scope: account)

    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) { try await client.issue() }
    #expect(await backend.grants.isEmpty)
    #expect(await backend.requests.isEmpty)
    #expect(try await vault.prepareIssue(scope: legacyScope).intent.idempotencyKey == legacy.intent.idempotencyKey)
}

@Test func changingAccountAppOrEnvironmentUsesTheNewSessionIdentityAndGrant() async throws {
    let vault = PasspointVault(store: MemoryKeyStore())
    let accountA = IssueBackend(loseFirstRequest: false, grantPrefix: "account-a")
    let accountB = IssueBackend(loseFirstRequest: false, grantPrefix: "account-b")
    let differentApp = IssueBackend(loseFirstRequest: false, grantPrefix: "app-b")
    let production = IssueBackend(loseFirstRequest: false, grantPrefix: "production")
    let sandboxA = try provisioner(vault: vault, backend: accountA)
    let sandboxB = try provisioner(vault: vault, backend: accountB, scope: "tenant-A:account-B")
    let sandboxAppB = try provisioner(vault: vault, backend: differentApp, appId: "app-B")
    let productionA = try provisioner(vault: vault, backend: production, environment: .production)

    let receipt = try await sandboxA.issue()
    _ = try await sandboxB.issue()
    _ = try await sandboxAppB.issue()
    _ = try await productionA.issue()
    _ = try await sandboxA.enrollment(enrollmentID: receipt.enrollmentId)

    let a = await accountA.grants
    let b = try #require(await accountB.grants.first)
    let appB = try #require(await differentApp.grants.first)
    let live = try #require(await production.grants.first)
    try #require(a.count == 2)
    #expect(a.map(\.purpose) == [.issue, .manage])
    #expect(a[1].enrollmentID == receipt.enrollmentId)
    #expect(a[0].installationPublicKey == a[1].installationPublicKey)
    #expect(a[0].installationPublicKey != b.installationPublicKey)
    #expect(a[0].installationPublicKey != appB.installationPublicKey)
    #expect(a[0].installationPublicKey != live.installationPublicKey)
    #expect(a.map(\.appId) == ["app-A", "app-A"])
    #expect(appB.appId == "app-B")
    #expect(b.environment == .sandbox)
    #expect(live.environment == .production)

    let requests = await accountA.requests
    #expect(requests.map { $0.url?.host } == ["staging.getiwas.com", "staging.getiwas.com"])
    #expect(requests.map { $0.value(forHTTPHeaderField: "X-IWAS-Passpoint-App-Id") } == ["app-A", "app-A"])
    #expect(requests.map { $0.value(forHTTPHeaderField: "Authorization") } ==
        ["DPoP account-a-1", "DPoP account-a-2"])
    #expect(await accountB.requests.first?.value(forHTTPHeaderField: "Authorization") == "DPoP account-b-1")
    #expect(await differentApp.requests.first?.value(forHTTPHeaderField: "X-IWAS-Passpoint-App-Id") == "app-B")
    #expect(await production.requests.first?.value(forHTTPHeaderField: "Authorization") == "DPoP production-1")
    #expect(await production.requests.first?.url?.host == "getiwas.com")
}

func provisioner(
    vault: PasspointVault, backend: IssueBackend, scope: String = "tenant-A:account-A",
    environment: PasspointClient.Environment = .sandbox, appId: String = "app-A"
) throws -> PasspointProvisioner {
    try PasspointProvisioner(environment: environment, appId: appId, accountScope: scope,
                            grantProvider: { await backend.grant(for: $0) }, vault: vault) {
        try await backend.send($0)
    }
}

actor IssueBackend {
    var revoked = false
    func revoke() { revoked = true }

    private(set) var requests: [URLRequest] = []
    private(set) var grants: [PasspointProvisioner.GrantRequest] = []

    private let loseFirstRequest: Bool
    private let grantPrefix: String
    private let futureExpiry: Bool

    init(loseFirstRequest: Bool = true, grantPrefix: String = "grant", futureExpiry: Bool = false) {
        self.loseFirstRequest = loseFirstRequest
        self.grantPrefix = grantPrefix
        self.futureExpiry = futureExpiry
    }

    func grant(for request: PasspointProvisioner.GrantRequest) -> String {
        grants.append(request)
        return "\(grantPrefix)-\(grants.count)"
    }

    func send(_ request: URLRequest) throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        if loseFirstRequest && requests.count == 1 { throw URLError(.networkConnectionLost) }
        let read = request.httpMethod == "GET"
        let fixture = try #require(Bundle.module.url(
            forResource: read ? (revoked ? "enrollment-revoked" : "enrollment-pending") : "issuance", withExtension: "json", subdirectory: "Fixtures"
        ))
        let url = try #require(request.url)
        var body = try Data(contentsOf: fixture)
        if !read && revoked {
            body = Data(String(decoding: body, as: UTF8.self)
                .replacingOccurrences(of: "enrollment-A", with: "enrollment-new")
                .replacingOccurrences(of: "credential-A1", with: "credential-new").utf8)
        }
        if !read && futureExpiry {
            let original = String(decoding: body, as: UTF8.self)
            let expiry = Date.now.addingTimeInterval(86_400).formatted(.iso8601)
            body = Data(original.replacingOccurrences(of: "2027-02-28T12:00:00.123Z", with: expiry).utf8)
        }
        return (body, try #require(
            HTTPURLResponse(url: url, statusCode: read ? 200 : 201, httpVersion: nil, headerFields: nil)
        ))
    }
}

final class MemoryKeyStore: PasspointKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: Data] = [:]
    private var records: [String: Data] = [:]

    func key(tag: String) throws -> SecKey? {
        try lock.withLock { try keys[tag].map(makeKey) }
    }

    func createKey(tag: String) throws -> SecKey {
        try lock.withLock {
            let bytes = keys[tag] ?? P256.Signing.PrivateKey().x963Representation
            keys[tag] = bytes
            return try makeKey(bytes)
        }
    }

    func record(tag: String) throws -> Data? {
        lock.withLock { records[tag] }
    }

    func saveRecord(_ data: Data, tag: String, replacing: Bool) throws {
        try lock.withLock {
            try #require((records[tag] != nil) == replacing)
            records[tag] = data
        }
    }

    func removeEAPKey(tag: String) throws {
        lock.withLock { keys[tag] = nil }
    }

    func removeRevokedIssue(recordTag: String, eapKeyTag: String) throws {
        lock.withLock {
            keys[eapKeyTag] = nil
            records[recordTag] = nil
        }
    }

    private func makeKey(_ bytes: Data) throws -> SecKey {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
        ]
        return try #require(SecKeyCreateWithData(bytes as CFData, attributes as CFDictionary, nil))
    }
}

private func base64URL(_ text: String) throws -> Data {
    let base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    return try #require(Data(base64Encoded: base64 + String(repeating: "=", count: (4 - base64.count % 4) % 4)))
}

@Test(arguments: ["sandbox", "production"])
func configurationDecodesExport(environment: String) throws {
    var values = validConfigurationValues
    values["environment"] = environment
    let configuration = try PasspointConfiguration(data: JSONSerialization.data(withJSONObject: values))
    #expect(configuration.environment == (environment == "sandbox" ? .sandbox : .production))
    #expect(configuration.appId == values["appId"])
}

@Test(arguments: ["environment", "appId"])
func configurationRejectsMissingFields(field: String) throws {
    var values = validConfigurationValues
    values.removeValue(forKey: field)
    let missing = try JSONSerialization.data(withJSONObject: values)
    #expect(throws: PasspointConfiguration.Error.invalidJSON) {
        try PasspointConfiguration(data: missing)
    }
}

@Test(arguments: ["{", "[]", "null", "{\"environment\":123}"])
func configurationRejectsMalformedJSONWithoutLeakingValues(json: String) {
    #expect(throws: PasspointConfiguration.Error.invalidJSON) {
        try PasspointConfiguration(data: Data(json.utf8))
    }
}

@Test func configurationValidatesEnvironmentAndAppID() throws {
    for (field, value) in [("environment", "staging"), ("appId", "  ")] {
        var values = validConfigurationValues
        values[field] = value
        let data = try JSONSerialization.data(withJSONObject: values)
        #expect(throws: PasspointConfiguration.Error.invalidField(field)) {
            try PasspointConfiguration(data: data)
        }
    }

}

@Test func configurationLoadsHostBundleAndConfiguresWithoutRequestingGrant() async throws {
    let fixture = try ConfigurationBundle()
    defer { try? FileManager.default.removeItem(at: fixture.directory) }
    let counter = ConfigurationGrantCounter()
    let loaded = try PasspointConfiguration.load(bundle: fixture.bundle)
    #expect(loaded.appId == "test-app")
    _ = try PasspointProvisioner.configure(bundle: fixture.bundle, accountScope: "account-123") { _ in
        await counter.request()
    }
    #expect(throws: PasspointProvisioner.Error.invalidAccountScope) {
        try PasspointProvisioner.configure(bundle: fixture.bundle, accountScope: "  ") { _ in "unused" }
    }
    #expect(await counter.count == 0)

    #expect(try PasspointConfiguration.load(bundle: fixture.bundle, resourceName: "Custom").appId == "test-app")

    #expect(throws: PasspointConfiguration.Error.missingResource("Missing")) {
        try PasspointProvisioner.configure(bundle: fixture.bundle, resourceName: "Missing", accountScope: "account-123") { _ in "unused" }
    }
}

private let validConfigurationValues = [
    "environment": "sandbox",
    "appId": "test-app"
]

private struct ConfigurationBundle {
    let directory: URL
    let bundle: Bundle

    init() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString).appendingPathExtension("bundle")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let info = ["CFBundleIdentifier": "com.getiwas.configuration-fixture", "CFBundlePackageType": "BNDL"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
            .write(to: directory.appendingPathComponent("Info.plist"))
        try JSONSerialization.data(withJSONObject: validConfigurationValues)
            .write(to: directory.appendingPathComponent("PasspointConfig.json"))
        try JSONSerialization.data(withJSONObject: validConfigurationValues)
            .write(to: directory.appendingPathComponent("Custom.json"))
        bundle = try #require(Bundle(url: directory))
    }
}

private actor ConfigurationGrantCounter {
    var count = 0

    func request() -> String {
        count += 1
        return "unused"
    }
}

@Test @MainActor func setupWiFiRetriesInstallationWithSameIssuance() async throws {
    let backend = IssueBackend(loseFirstRequest: false, futureExpiry: true)
    let client = try provisioner(vault: PasspointVault(store: MemoryKeyStore()), backend: backend)

    do {
        _ = try await client.setupWiFi(preflight: { throw PasspointSetupError.unsupportedPlatform }, install: { _ in
            Issue.record("Installation must follow preflight")
            return .applied
        })
        Issue.record("Expected preflight failure")
    } catch let failure as PasspointSetupFailure {
        #expect(failure.stage == .preflight)
        #expect(failure.underlyingError as? PasspointSetupError == .unsupportedPlatform)
    }
    #expect(await backend.requests.isEmpty)

    do {
        _ = try await client.setupWiFi(preflight: {}, install: { _ in throw PasspointSetupError.userDenied })
        Issue.record("Expected user denial")
    } catch let failure as PasspointSetupFailure {
        #expect(failure.stage == .installation)
        #expect(failure.underlyingError as? PasspointSetupError == .userDenied)
    }

    let result = try await client.setupWiFi(preflight: {}, install: { issued in
        #expect(issued.enrollmentId == "enrollment-A")
        return .applied
    })
    #expect(result.configuration == .applied)
    #expect(await backend.requests.count == 1)
}
