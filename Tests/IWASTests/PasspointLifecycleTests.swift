import Foundation
import Testing
@testable import IWAS

private actor StatusFeed {
    var values: [Passpoint.Enrollment]
    init(_ values: [Passpoint.Enrollment]) { self.values = values }
    func next() throws -> Passpoint.Enrollment {
        guard !values.isEmpty else { throw URLError(.notConnectedToInternet) }
        return values.removeFirst()
    }
}

@MainActor @Test func lifecycleSeparatesInstallationFromNetworkAndKeepsOfflineStatus() async throws {
    func fixture(_ state: String) throws -> Passpoint.Enrollment {
        let file = try #require(Bundle.module.url(forResource: "enrollment-" + state, withExtension: "json", subdirectory: "Fixtures"))
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(Passpoint.Enrollment.self, from: Data(contentsOf: file))
    }
    let feed = try StatusFeed([fixture("pending"), fixture("promoted"), fixture("revoked"), fixture("pending")])
    let monitor = PasspointLifecycle(id: "enrollment-A") { try await feed.next() }
    monitor.installation(.applied)
    var observed: [PasspointSnapshot.Network] = []
    try await monitor.observe { observed.append($0.network) }
    #expect(observed == [.pendingEAP, .promoted])
    #expect(monitor.snapshot.installation == .applied)
    #expect(try await monitor.refresh().network == .deadlineUnverified)
    #expect(try await monitor.refresh().network == .deadlineUnverified)
    await #expect(throws: URLError.self) { try await monitor.refresh() }
    #expect(monitor.snapshot.stale)
    #expect(monitor.snapshot.network == .deadlineUnverified)
}

private actor ReconnectingFeed {
    private var first = true

    func read() throws -> Passpoint.Enrollment {
        if first {
            first = false
            throw URLError(.notConnectedToInternet)
        }
        let file = try #require(Bundle.module.url(forResource: "enrollment-pending", withExtension: "json",
                                                   subdirectory: "Fixtures"))
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(Passpoint.Enrollment.self, from: Data(contentsOf: file))
    }
}

@MainActor @Test func offlineStartResumesWithoutAssumingInstallation() async throws {
    let feed = ReconnectingFeed()
    let monitor = PasspointLifecycle(id: "enrollment-A") { try await feed.read() }
    await #expect(throws: URLError.self) { try await monitor.refresh() }
    #expect(monitor.snapshot.stale && monitor.snapshot.network == .unknown)
    let online = try await monitor.refresh()
    #expect(!online.stale && online.network == .pendingEAP)
    #expect(online.installation == .unknown)
}
