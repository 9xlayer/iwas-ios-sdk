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
    #expect(original.identity.publicKey != other.identity.publicKey)
    #expect(original.intent.csrPEM != other.intent.csrPEM)
    let after = PasspointVault(store: store, now: { start.addingTimeInterval(86_400) })
    await #expect(throws: PasspointProvisioner.Error.reconciliationRequired) {
        try await after.prepareIssue(scope: "sandbox.account-A")
    }
}

@Test func changingAccountOrEnvironmentUsesTheNewSessionIdentityAndGrant() async throws {
    let vault = PasspointVault(store: MemoryKeyStore())
    let accountA = IssueBackend(loseFirstRequest: false, grantPrefix: "account-a")
    let accountB = IssueBackend(loseFirstRequest: false, grantPrefix: "account-b")
    let production = IssueBackend(loseFirstRequest: false, grantPrefix: "production")
    let sandboxA = try provisioner(vault: vault, backend: accountA)
    let sandboxB = try provisioner(vault: vault, backend: accountB, scope: "tenant-A:account-B")
    let productionA = try provisioner(vault: vault, backend: production, environment: .production)

    let receipt = try await sandboxA.issue()
    _ = try await sandboxB.issue()
    _ = try await productionA.issue()
    _ = try await sandboxA.enrollment(enrollmentID: receipt.enrollmentId)

    let a = await accountA.grants
    let b = try #require(await accountB.grants.first)
    let live = try #require(await production.grants.first)
    try #require(a.count == 2)
    #expect(a.map(\.purpose) == [.issue, .manage])
    #expect(a[1].enrollmentID == receipt.enrollmentId)
    #expect(a[0].installationPublicKey == a[1].installationPublicKey)
    #expect(a[0].installationPublicKey != b.installationPublicKey)
    #expect(a[0].installationPublicKey != live.installationPublicKey)
    #expect(b.environment == .sandbox)
    #expect(live.environment == .production)

    let requests = await accountA.requests
    #expect(requests.map { $0.url?.host } == ["staging.getiwas.com", "staging.getiwas.com"])
    #expect(requests.map { $0.value(forHTTPHeaderField: "Authorization") } ==
        ["DPoP account-a-1", "DPoP account-a-2"])
    #expect(await accountB.requests.first?.value(forHTTPHeaderField: "Authorization") == "DPoP account-b-1")
    #expect(await production.requests.first?.value(forHTTPHeaderField: "Authorization") == "DPoP production-1")
    #expect(await production.requests.first?.url?.host == "getiwas.com")
}

private func provisioner(
    vault: PasspointVault, backend: IssueBackend, scope: String = "tenant-A:account-A",
    environment: PasspointClient.Environment = .sandbox
) throws -> PasspointProvisioner {
    try PasspointProvisioner(environment: environment, accountScope: scope,
                            grantProvider: { await backend.grant(for: $0) }, vault: vault) {
        try await backend.send($0)
    }
}

private actor IssueBackend {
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
            forResource: read ? "enrollment-pending" : "issuance", withExtension: "json", subdirectory: "Fixtures"
        ))
        let url = try #require(request.url)
        var body = try Data(contentsOf: fixture)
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

private final class MemoryKeyStore: PasspointKeyStore, @unchecked Sendable {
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

@Test(arguments: ["sandbox", "production"], [true, false])
func configurationDecodesExport(environment: String, hasDefaultVenue: Bool) throws {
    var values = validConfigurationValues
    values["environment"] = environment
    values["venueID"] = hasDefaultVenue ? "123" : nil
    let configuration = try PasspointConfiguration(data: JSONSerialization.data(withJSONObject: values))
    #expect(configuration.environment == (environment == "sandbox" ? .sandbox : .production))
    #expect(configuration.grantEndpoint == values["grantEndpoint"])
    #expect(configuration.venueAccessEndpoint == values["venueAccessEndpoint"])
    #expect(configuration.venueID == values["venueID"])
}

@Test(arguments: ["environment", "grantEndpoint", "venueAccessEndpoint"])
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

@Test func configurationValidatesEndpointsEnvironmentAndVenue() throws {
    for (field, value) in [
        ("environment", "staging"),
        ("grantEndpoint", "http://backend.example/grant"),
        ("venueAccessEndpoint", "https://user:password@backend.example/access"),
        ("venueAccessEndpoint", "https://backend.example/access#fragment"),
        ("venueAccessEndpoint", "https://backend.example:65536/access"),
        ("venueAccessEndpoint", "https://backend.example/with spaces"),
        ("venueID", "  ")
    ] {
        var values = validConfigurationValues
        values[field] = value
        let data = try JSONSerialization.data(withJSONObject: values)
        #expect(throws: PasspointConfiguration.Error.invalidField(field)) {
            try PasspointConfiguration(data: data)
        }
    }
    for endpoint in ["https://other.example/access", "https://backend.example:444/access"] {
        var values = validConfigurationValues
        values["venueAccessEndpoint"] = endpoint
        let data = try JSONSerialization.data(withJSONObject: values)
        #expect(throws: PasspointConfiguration.Error.mismatchedBackendOrigin) {
            try PasspointConfiguration(data: data)
        }
    }
    var equivalentOrigin = validConfigurationValues
    equivalentOrigin["venueAccessEndpoint"] = "https://BACKEND.example:443/access"
    _ = try PasspointConfiguration(data: JSONSerialization.data(withJSONObject: equivalentOrigin))
}

@Test func configurationLoadsHostBundleAndConfiguresWithoutRequestingGrant() async throws {
    let fixture = try ConfigurationBundle()
    defer { try? FileManager.default.removeItem(at: fixture.directory) }
    let counter = ConfigurationGrantCounter()
    let loaded = try PasspointConfiguration.load(bundle: fixture.bundle)
    #expect(loaded.venueID == "123")
    _ = try PasspointProvisioner.configure(bundle: fixture.bundle, accountScope: "account-123") { _ in
        await counter.request()
    }
    #expect(throws: PasspointProvisioner.Error.invalidAccountScope) {
        try PasspointProvisioner.configure(bundle: fixture.bundle, accountScope: "  ") { _ in "unused" }
    }
    #expect(await counter.count == 0)

    #expect(try PasspointConfiguration.load(bundle: fixture.bundle, resourceName: "Custom").venueID == "123")

    #expect(throws: PasspointConfiguration.Error.missingResource("Missing")) {
        try PasspointProvisioner.configure(bundle: fixture.bundle, resourceName: "Missing", accountScope: "account-123") { _ in "unused" }
    }
}

private let validConfigurationValues = [
    "environment": "sandbox",
    "grantEndpoint": "https://backend.example/grant",
    "venueAccessEndpoint": "https://backend.example/access",
    "venueID": "123"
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

@Test @MainActor func setupWiFiStopsAtAuthorizationAndRetriesWithSameIssuance() async throws {
    let backend = IssueBackend(loseFirstRequest: false, futureExpiry: true)
    let client = try provisioner(vault: PasspointVault(store: MemoryKeyStore()), backend: backend)

    do {
        _ = try await client.setupWiFi(authorizeOrganizationAccess: { _ in
            Issue.record("Authorization must follow preflight")
        }, preflight: { throw PasspointSetupError.unsupportedPlatform }, install: { _ in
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
        _ = try await client.setupWiFi(authorizeOrganizationAccess: { _ in },
                                  preflight: {}, install: { _ in throw PasspointSetupError.userDenied })
        Issue.record("Expected user denial")
    } catch let failure as PasspointSetupFailure {
        #expect(failure.stage == .installation)
        #expect(failure.underlyingError as? PasspointSetupError == .userDenied)
    }

    var authorized = false
    let result = try await client.setupWiFi(authorizeOrganizationAccess: { enrollment in
        #expect(enrollment == "enrollment-A")
        authorized = true
    }, preflight: {}, install: { issued in
        #expect(authorized)
        #expect(issued.enrollmentId == "enrollment-A")
        return .applied
    })
    #expect(result.configuration == .applied)
    #expect(await backend.requests.count == 1)
}


@Test @MainActor func setupWiFiDoesNotInstallWhenBackendReturnsHTTP200WithOrganizationAccessDenied() async throws {
    struct MerchantVenueResponse: Decodable {
        let allowed: Bool
    }
    enum MerchantError: Error, Equatable {
        case invalidStatus
        case organizationAccessDenied
    }

    let backend = IssueBackend(loseFirstRequest: false, futureExpiry: true)
    let client = try provisioner(vault: PasspointVault(store: MemoryKeyStore()), backend: backend)
    let url = try #require(URL(string: "https://merchant.example/wifi/organization-access"))
    let response = try #require(HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil))
    var installationAttempted = false

    do {
        _ = try await client.setupWiFi(authorizeOrganizationAccess: { enrollment in
            #expect(enrollment == "enrollment-A")
            guard (200..<300).contains(response.statusCode) else { throw MerchantError.invalidStatus }
            let body = Data(#"{"allowed":false}"#.utf8)
            let decision = try JSONDecoder().decode(MerchantVenueResponse.self, from: body)
            guard decision.allowed else { throw MerchantError.organizationAccessDenied }
        }, preflight: {}, install: { _ in
            installationAttempted = true
            return .applied
        })
        Issue.record("Expected organization access denial")
    } catch let failure as PasspointSetupFailure {
        #expect(failure.stage == .organizationAccess)
        #expect(failure.enrollmentID == "enrollment-A")
        #expect(failure.underlyingError as? MerchantError == .organizationAccessDenied)
    }

    #expect(!installationAttempted)
    let receipt = try await client.issue()
    #expect(receipt.enrollmentId == "enrollment-A")
    #expect(await backend.requests.count == 1)
}


@Test func configurationAcceptsOrganizationAccessEndpointWithoutVenue() throws {
    let data = Data("""
    {
      "environment": "sandbox",
      "grantEndpoint": "https://backend.example/grant",
      "organizationAccessEndpoint": "https://backend.example/access"
    }
    """.utf8)
    let config = try PasspointConfiguration(data: data)
    #expect(config.organizationAccessEndpoint == "https://backend.example/access")
    #expect(config.venueID == nil)
}


@Test @MainActor func setupWiFiWithoutConfiguredProviderFailsBeforeIssuance() async throws {
    let backend = IssueBackend(loseFirstRequest: false)
    let client = try provisioner(vault: PasspointVault(store: MemoryKeyStore()), backend: backend)
    do {
        _ = try await client.setupWiFi()
        Issue.record("Expected the missing access provider error")
    } catch let failure as PasspointSetupFailure {
        #expect(failure.stage == .preflight)
        #expect(failure.underlyingError as? PasspointSetupError == .missingOrganizationAccessProvider)
        #expect(failure.enrollmentID == nil)
    }
    #expect(await backend.requests.isEmpty)
}
