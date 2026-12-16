import Foundation
import Testing
@testable import IWAS

private func enrollment(_ name: String) throws -> Passpoint.Enrollment {
    let url = try #require(Bundle.module.url(forResource: "enrollment-" + name, withExtension: "json",
                                             subdirectory: "Fixtures"))
    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601
    return try decoder.decode(Passpoint.Enrollment.self, from: Data(contentsOf: url))
}

// Hold the first read even after cancellation to model a non-cooperative transport.
private actor DelayedRead {
    private var blocked: CheckedContinuation<Void, Never>?
    private let started = AsyncStream<Void>.makeStream()
    private let fail: Bool
    private var initial: Passpoint.Enrollment?

    init(fail: Bool, initial: Passpoint.Enrollment? = nil) {
        self.fail = fail
        self.initial = initial
    }

    func fetch() async throws -> Passpoint.Enrollment {
        if let initial {
            self.initial = nil
            return initial
        }
        if blocked != nil { return try enrollment("promoted") }
        await withCheckedContinuation { continuation in
            blocked = continuation
            started.continuation.yield()
        }
        if fail { throw URLError(.timedOut) }
        return try enrollment("revoked")
    }

    func waitForRequest() async {
        for await _ in started.stream { return }
    }

    func release() {
        blocked?.resume()
        blocked = nil
    }
}

@MainActor @Test(arguments: [false, true])
func cancelledStatusCannotPublishLateResults(fail: Bool) async throws {
    let delayed = try DelayedRead(fail: fail, initial: enrollment("pending"))
    let monitor = PasspointLifecycle(id: "enrollment-A") { try await delayed.fetch() }
    #expect(try await monitor.refresh().network == .pendingEAP)
    let task = Task { try await monitor.refresh() }
    await delayed.waitForRequest()
    task.cancel()
    await delayed.release()
    do {
        _ = try await task.value
        Issue.record("Cancelled read returned a snapshot")
    } catch {
        #expect(error is CancellationError || (fail && (error as? URLError)?.code == .timedOut))
    }
    #expect(monitor.snapshot.network == .pendingEAP && !monitor.snapshot.stale)
}

@MainActor @Test(arguments: [false, true])
func latestStatusRequestWins(fail: Bool) async throws {
    let delayed = DelayedRead(fail: fail)
    let monitor = PasspointLifecycle(id: "enrollment-A") { try await delayed.fetch() }
    let older = Task { try await monitor.refresh() }
    await delayed.waitForRequest()
    let latest = try await monitor.refresh()
    await delayed.release()
    #expect(latest.network == .promoted)
    if fail {
        await #expect(throws: URLError.self) { try await older.value }
    } else {
        #expect(try await older.value.network == .promoted)
    }
    #expect(monitor.snapshot.network == .promoted && !monitor.snapshot.stale)
}

@MainActor @Test(.timeLimit(.minutes(2)))
func pendingObservationEndsAfterBoundedBackoff() async throws {
    let pending = try enrollment("pending")
    let monitor = PasspointLifecycle(id: pending.enrollmentId) { pending }
    let clock = ContinuousClock()
    var previous = clock.now
    var intervals: [Duration] = []
    try await monitor.observe { snapshot in
        #expect(snapshot.network == .pendingEAP)
        let now = clock.now
        intervals.append(previous.duration(to: now))
        previous = now
    }
    #expect(intervals.count == 6)
    for (elapsed, seconds) in zip(intervals.dropFirst(), [1, 2, 4, 8, 16]) {
        #expect(elapsed >= .seconds(seconds))
    }
}
