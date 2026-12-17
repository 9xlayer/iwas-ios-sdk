import CryptoKit
import SwiftUI

private let files = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
private let accepted = files.appendingPathComponent("accepted")
private let confirm = files.appendingPathComponent("confirm")

private struct CheckFailure: Error { let line: Int }
private func require(_ condition: Bool, line: Int = #line) throws {
    if !condition { throw CheckFailure(line: line) }
}

private actor Fixture {
    let restart = FileManager.default.fileExists(atPath: accepted.path)
    var grants = 0
    var requests = 0

    func grant(_ input: PasspointProvisioner.GrantRequest) throws -> String {
        grants += 1
        try require(!restart || FileManager.default.fileExists(atPath: confirm.path))
        try require(input.purpose == (restart || grants > 1 ? .accountSwitch : .issue))
        return "fixture-\(grants)"
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests += 1
        guard let url = request.url, request.httpMethod == "POST" else { throw CheckFailure(line: #line) }
        let switching = url.path.hasSuffix("/switch-account")
        var receipt = try String(contentsOf: Bundle.main.bundleURL.appendingPathComponent("issuance.json"),
                                 encoding: .utf8)
        if switching {
            guard let key = request.value(forHTTPHeaderField: "Idempotency-Key"), let body = request.httpBody,
                  let fields = try JSONSerialization.jsonObject(with: body) as? [String: Any],
                  let csr = fields["csrPem"] as? String else { throw CheckFailure(line: #line) }
            let hash = Data(SHA256.hash(data: Data((key + ":" + csr).utf8)))
            if !restart {
                try hash.write(to: accepted, options: .atomic)
                try await Task.sleep(nanoseconds: 60_000_000_000)
                throw CheckFailure(line: #line)
            }
            try require(try Data(contentsOf: accepted) == hash)
            receipt = receipt.replacingOccurrences(of: "enrollment-A", with: "target-B")
                .replacingOccurrences(of: "credential-A1", with: "leaf-B")
        }
        guard let response = HTTPURLResponse(url: url, statusCode: switching ? 200 : 201,
                                             httpVersion: nil, headerFields: nil) else { throw CheckFailure(line: #line) }
        return (Data(receipt.utf8), response)
    }

    func verifyCount(_ expected: Int) throws {
        try require(grants == expected && requests == expected)
    }
}

private func verify() async throws {
    let server = Fixture()
    func client(_ name: String) throws -> PasspointProvisioner {
        try PasspointProvisioner(environment: .sandbox, appId: "app-A", accountScope: name,
            grantProvider: { try await server.grant($0) }, vault: .shared,
            transport: { try await server.send($0) })
    }
    let source = try client("A")
    let target = try client("B")
    if !server.restart {
        let id = try await source.issue().enrollmentId
        try require(try await target.pendingSwitchEnrollmentID(from: source) == nil)
        _ = try await target.switchAccount(from: source, enrollmentID: id, confirmed: true)
        throw CheckFailure(line: #line)
    }
    do {
        _ = try await source.savedEnrollmentID()
        throw CheckFailure(line: #line)
    } catch PasspointProvisioner.Error.reconciliationRequired {}
    try require(try await target.savedEnrollmentID() == nil)
    try require(try await client("C").pendingSwitchEnrollmentID(from: source) == nil)
    try require(try await target.pendingSwitchEnrollmentID(from: client("C")) == nil)
    guard let id = try await target.pendingSwitchEnrollmentID(from: source) else { throw CheckFailure(line: #line) }
    try require(id == "enrollment-A")
    do {
        _ = try await target.switchAccount(from: source, enrollmentID: id, confirmed: false)
        throw CheckFailure(line: #line)
    } catch PasspointProvisioner.Error.invalidAccountScope {}
    try await server.verifyCount(0)
    try Data("ready".utf8).write(to: files.appendingPathComponent("restored"), options: .atomic)
    while !FileManager.default.fileExists(atPath: confirm.path) { try await Task.sleep(nanoseconds: 100_000_000) }
    let next = try await target.switchAccount(from: source, enrollmentID: id, confirmed: true)
    try require(next.enrollmentId == "target-B")
    try require(try await client("A").savedEnrollmentID() == nil)
    try require(try await client("B").savedEnrollmentID() == "target-B")
    try require(try await target.pendingSwitchEnrollmentID(from: source) == nil)
    let replay = try await target.switchAccount(from: source, enrollmentID: id, confirmed: true)
    try require(replay.enrollmentId == next.enrollmentId)
    try await server.verifyCount(1)
}
@main
struct SwitchProbeApp: App {
    var body: some Scene {
        WindowGroup {
            Text("Offline Switch check").task {
                let outcome: String
                do {
                    try await verify()
                    outcome = "PASS"
                } catch let error as PasspointProvisioner.Error {
                    outcome = "FAIL \(error)"
                } catch let error as CheckFailure {
                    outcome = "FAIL line \(error.line)"
                } catch {
                    outcome = "FAIL \(type(of: error))"
                }
                do {
                    try outcome.write(to: files.appendingPathComponent("result"), atomically: true, encoding: .utf8)
                } catch {
                    assertionFailure("Could not persist the probe result")
                }
            }
        }
    }
}
